using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Xunit;

namespace Authdog.Mcp.Sdk.Tests
{
    /// <summary>
    /// Runs the shared vectors in ../conformance against a real local HTTP server.
    /// </summary>
    public class ConformanceTests
    {
        private static string VectorsDir()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null)
            {
                var candidate = Path.Combine(dir.FullName, "conformance", "vectors");
                if (Directory.Exists(candidate))
                    return candidate;
                dir = dir.Parent;
            }
            throw new DirectoryNotFoundException("conformance/vectors not found");
        }

        private static int FreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            var port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private sealed record Seen(string Method, string Uri, string? Authorization);

        [Fact]
        public async Task Vectors()
        {
            var vectors = Directory.GetFiles(VectorsDir(), "*.json")
                .SelectMany(f => JsonNode.Parse(File.ReadAllText(f))!["vectors"]!.AsArray())
                .Select(v => v!.AsObject())
                .ToList();
            Assert.NotEmpty(vectors);

            var failures = new List<string>();
            foreach (var vector in vectors)
            {
                var id = vector["id"]!.GetValue<string>();
                try
                {
                    await RunAsync(vector);
                }
                catch (Exception ex)
                {
                    failures.Add($"{id}: {ex.Message}");
                }
            }

            Assert.True(failures.Count == 0, "conformance failures:\n" + string.Join("\n", failures));
        }

        private static async Task RunAsync(JsonObject vector)
        {
            var token = vector["token"]!.GetValue<string>();
            var up = vector["upstream"]!.AsObject();
            var config = vector["config"]?.AsObject();
            var want = vector["expect"]!.AsObject();
            var seen = new List<Seen>();

            var port = FreePort();
            using var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            listener.Start();

            var serving = Task.Run(async () =>
            {
                while (listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try
                    {
                        ctx = await listener.GetContextAsync();
                    }
                    catch (Exception)
                    {
                        return;
                    }

                    lock (seen)
                    {
                        seen.Add(new Seen(
                            ctx.Request.HttpMethod,
                            ctx.Request.RawUrl ?? string.Empty,
                            ctx.Request.Headers["Authorization"]));
                    }

                    if (up["drop"]?.GetValue<bool>() == true)
                    {
                        ctx.Response.Abort();
                        continue;
                    }

                    if (up["delayMs"] is JsonNode delay)
                        await Task.Delay(delay.GetValue<int>());

                    var raw = up["rawBody"]?.GetValue<string>() ?? up["body"]?.ToJsonString() ?? "{}";
                    var bytes = Encoding.UTF8.GetBytes(raw);
                    try
                    {
                        ctx.Response.StatusCode = up["status"]?.GetValue<int>() ?? 200;
                        ctx.Response.ContentType = "application/json";
                        ctx.Response.ContentLength64 = bytes.Length;
                        await ctx.Response.OutputStream.WriteAsync(bytes);
                        ctx.Response.Close();
                    }
                    catch (Exception)
                    {
                        // client gave up (timeout vector)
                    }
                }
            });

            try
            {
                var options = new AuthdogVerifierOptions
                {
                    BaseUrl = $"http://127.0.0.1:{port}" + (config?["baseUrlSuffix"]?.GetValue<string>() ?? string.Empty),
                    Timeout = TimeSpan.FromMilliseconds(config?["timeoutMs"]?.GetValue<int>() ?? 10000),
                };
                var verifier = new AuthdogVerifier(options);

                Types.AuthInfo? info = null;
                AuthdogException? failure = null;
                try
                {
                    info = await verifier.VerifyTokenAsync(token);
                }
                catch (AuthdogException ex)
                {
                    failure = ex;
                }

                var outcome = want["outcome"]!.GetValue<string>();
                switch (outcome)
                {
                    case "ok":
                        Assert.True(failure is null, $"unexpected error: {failure}");
                        var a = want["authInfo"]?.AsObject() ?? new JsonObject();
                        Assert.Equal(token, info!.Token);
                        if (a["subject"] is JsonNode s) Assert.Equal(s.GetValue<string>(), info.Subject);
                        if (a["username"] is JsonNode u) Assert.Equal(u.GetValue<string>(), info.Username);
                        if (a.ContainsKey("email"))
                            Assert.Equal(a["email"]?.GetValue<string>(), info.Email);
                        Assert.Empty(info.Scopes);
                        if (a["hasExpiresAt"] is JsonNode h)
                            Assert.Equal(h.GetValue<bool>(), info.ExpiresAt is not null);
                        if (a["expiresInSecondsApprox"] is JsonNode e && info.ExpiresAt is not null)
                        {
                            var delta = (info.ExpiresAt.Value - DateTimeOffset.UtcNow).TotalSeconds;
                            Assert.True(Math.Abs(delta - e.GetValue<int>()) < 5, $"expires delta {delta}");
                        }
                        break;
                    case "authentication_error":
                        Assert.True(failure is AuthenticationException, $"want authentication error, got {failure}");
                        break;
                    default:
                        Assert.True(failure is ApiException, $"want API error, got {failure}");
                        break;
                }

                if (want["requests"] is JsonNode n)
                    Assert.Equal(n.GetValue<int>(), seen.Count);
                if (want["request"] is JsonObject req && seen.Count > 0)
                {
                    var got = seen[0];
                    if (req["method"] is JsonNode m) Assert.Equal(m.GetValue<string>(), got.Method);
                    if (req["path"] is JsonNode p) Assert.Equal(p.GetValue<string>(), got.Uri);
                    if (req["authorization"] is JsonNode auth)
                        Assert.Equal(auth.GetValue<string>(), got.Authorization);
                }

                var mustNot = want["messageMustNotContainToken"]?.GetValue<bool>() ?? true;
                if (failure is not null && mustNot && !string.IsNullOrWhiteSpace(token))
                    Assert.DoesNotContain(token, failure.Message);
            }
            finally
            {
                listener.Abort();
                await serving;
            }
        }
    }
}
