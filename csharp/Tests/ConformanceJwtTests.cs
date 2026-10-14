using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;
using Xunit;

namespace Authdog.Mcp.Sdk.Tests
{
    internal static class ConformanceDir
    {
        public static string Find(string tier)
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null)
            {
                var candidate = Path.Combine(dir.FullName, "conformance", tier);
                if (Directory.Exists(candidate))
                    return candidate;
                dir = dir.Parent;
            }

            throw new DirectoryNotFoundException($"conformance/{tier} not found");
        }

        public static List<JsonObject> LoadVectors(string tier)
        {
            return Directory.GetFiles(Find(tier), "*.json")
                .OrderBy(f => f, StringComparer.Ordinal)
                .SelectMany(f => JsonNode.Parse(File.ReadAllText(f))!["vectors"]!.AsArray())
                .Select(v => v!.AsObject())
                .ToList();
        }
    }

    /// <summary>A clock the test advances by hand.</summary>
    internal sealed class ManualTimeProvider : TimeProvider
    {
        private readonly object _gate = new();
        private DateTimeOffset _now;

        public ManualTimeProvider(DateTimeOffset start)
        {
            _now = start;
        }

        public void Advance(TimeSpan by)
        {
            lock (_gate)
            {
                _now += by;
            }
        }

        public override DateTimeOffset GetUtcNow()
        {
            lock (_gate)
            {
                return _now;
            }
        }
    }

    /// <summary>
    /// Runs the jwt tier in ../conformance/jwt against a real local HTTP server
    /// (per-path routes, sequences, a pinned and advancing clock).
    /// </summary>
    public class ConformanceJwtTests
    {
        public static IEnumerable<object[]> VectorIds() =>
            ConformanceDir.LoadVectors("jwt").Select(v => new object[] { v["id"]!.GetValue<string>() });

        [Fact]
        public void LoadsVectors()
        {
            Assert.NotEmpty(ConformanceDir.LoadVectors("jwt"));
        }

        [Theory]
        [MemberData(nameof(VectorIds))]
        public async Task Vector(string id)
        {
            var vector = ConformanceDir.LoadVectors("jwt").Single(v => v["id"]!.GetValue<string>() == id);
            await RunVectorAsync(vector);
        }

        private static int FreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            var port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private static async Task RunVectorAsync(JsonObject vector)
        {
            var routes = vector["upstream"]?["routes"]?.AsObject() ?? new JsonObject();
            var hits = new Dictionary<string, int>(StringComparer.Ordinal);

            var port = FreePort();
            var baseUrl = $"http://127.0.0.1:{port}";
            using var listener = new HttpListener();
            listener.Prefixes.Add($"{baseUrl}/");
            listener.Start();

            var serving = Task.Run(async () =>
            {
                while (true)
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

                    _ = Task.Run(() => HandleAsync(ctx, routes, hits));
                }
            });

            try
            {
                var config = vector["config"]?.AsObject() ?? new JsonObject();
                var epoch = config["nowEpoch"]?.GetValue<long>() ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var clock = new ManualTimeProvider(DateTimeOffset.FromUnixTimeSeconds(epoch));

                string? Sub(string? value) => value?.Replace("{{base}}", baseUrl);

                var options = new AuthdogVerifierOptions
                {
                    BaseUrl = baseUrl,
                    Issuer = config["issuer"]?.GetValue<string>(),
                    Audience = config["audience"]?.GetValue<string>(),
                    JwksUri = Sub(config["jwksUri"]?.GetValue<string>()),
                    TimeProvider = clock,
                };

                var modeName = config["mode"]?.GetValue<string>();
                if (modeName == "jwt")
                    options.Mode = VerificationMode.Jwt;
                else if (modeName == "userinfo")
                    options.Mode = VerificationMode.Userinfo;
                else
                    options.Mode = VerificationMode.Auto;

                if (config["clockSkewSeconds"] is JsonNode skew)
                    options.ClockSkew = TimeSpan.FromSeconds(skew.GetValue<double>());
                if (config["maxRetries"] is JsonNode retries)
                    options.MaxRetries = retries.GetValue<int>();
                if (config["retryBaseDelayMs"] is JsonNode retryDelay)
                    options.RetryBaseDelay = TimeSpan.FromMilliseconds(retryDelay.GetValue<double>());
                if (config["jwksCacheSeconds"] is JsonNode cacheSeconds)
                    options.JwksCacheTtl = TimeSpan.FromSeconds(cacheSeconds.GetValue<double>());
                if (config["jwksCooldownSeconds"] is JsonNode cooldownSeconds)
                    options.JwksCooldown = TimeSpan.FromSeconds(cooldownSeconds.GetValue<double>());
                if (config["userinfoCacheSeconds"] is JsonNode userinfoSeconds)
                    options.UserinfoCacheTtl = TimeSpan.FromSeconds(userinfoSeconds.GetValue<double>());
                if (config["timeoutMs"] is JsonNode timeoutMs)
                    options.Timeout = TimeSpan.FromMilliseconds(timeoutMs.GetValue<double>());
                if (config["introspection"] is JsonObject introspection)
                {
                    options.Introspection = new IntrospectionOptions
                    {
                        Endpoint = Sub(introspection["endpoint"]?.GetValue<string>()),
                        ClientId = introspection["clientId"]!.GetValue<string>(),
                        ClientSecret = introspection["clientSecret"]!.GetValue<string>(),
                    };
                }

                var verifier = new AuthdogVerifier(options);
                var topLevelExpect = vector["expect"] as JsonObject;

                if (vector["steps"] is JsonArray steps)
                {
                    foreach (var stepNode in steps)
                    {
                        var step = stepNode!.AsObject();
                        clock.Advance(TimeSpan.FromSeconds(step["advanceSeconds"]?.GetValue<int>() ?? 0));
                        var stepToken = step["token"]?.GetValue<string>() ?? vector["token"]!.GetValue<string>();
                        await RunAsync(verifier, stepToken, step["expect"]!.AsObject());
                    }
                }
                else if (vector["concurrent"] is JsonNode concurrent)
                {
                    var token = vector["token"]!.GetValue<string>();
                    await Task.WhenAll(Enumerable.Range(0, concurrent.GetValue<int>())
                        .Select(_ => RunAsync(verifier, token, topLevelExpect!)));
                }
                else
                {
                    await RunAsync(verifier, vector["token"]!.GetValue<string>(), topLevelExpect!);
                }

                var wantHits = (vector["expectAfter"]?["requestsTo"] ?? topLevelExpect?["requestsTo"]) as JsonObject;
                if (wantHits is not null)
                {
                    foreach (var pair in wantHits)
                    {
                        int actual;
                        lock (hits)
                        {
                            hits.TryGetValue(pair.Key, out actual);
                        }

                        Assert.True(
                            pair.Value!.GetValue<int>() == actual,
                            $"requests to {pair.Key}: want {pair.Value!.GetValue<int>()}, got {actual}");
                    }
                }
            }
            finally
            {
                listener.Close();
                try
                {
                    await serving;
                }
                catch (Exception)
                {
                    // listener torn down
                }
            }
        }

        private static async Task RunAsync(AuthdogVerifier verifier, string token, JsonObject want)
        {
            AuthInfo? info = null;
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
                    if (a["subject"] is JsonNode subject)
                        Assert.Equal(subject.GetValue<string>(), info!.Subject);
                    if (a["username"] is JsonNode username)
                        Assert.Equal(username.GetValue<string>(), info!.Username);
                    if (a.ContainsKey("email"))
                        Assert.Equal(a["email"]?.GetValue<string>(), info!.Email);
                    if (a["scopes"] is JsonArray scopes)
                        Assert.Equal(scopes.Select(s => s!.GetValue<string>()).ToList(), info!.Scopes.ToList());
                    if (a["hasExpiresAt"] is JsonNode hasExpiry)
                        Assert.Equal(hasExpiry.GetValue<bool>(), info!.ExpiresAt is not null);
                    if (a["expiresAtEpoch"] is JsonNode epoch)
                        Assert.Equal(epoch.GetValue<long>(), info!.ExpiresAt!.Value.ToUnixTimeSeconds());
                    break;
                case "authentication_error":
                    Assert.True(failure is AuthenticationException, $"want authentication error, got {failure?.ToString() ?? "success"}");
                    break;
                default:
                    Assert.True(failure is ApiException, $"want API error, got {failure?.ToString() ?? "success"}");
                    break;
            }

            if (failure is not null && !string.IsNullOrWhiteSpace(token))
                Assert.DoesNotContain(token, failure.Message);
        }

        private static async Task HandleAsync(HttpListenerContext ctx, JsonObject routes, Dictionary<string, int> hits)
        {
            try
            {
                var path = (ctx.Request.RawUrl ?? string.Empty).Split('?')[0];
                int index;
                lock (hits)
                {
                    hits.TryGetValue(path, out index);
                    hits[path] = index + 1;
                }

                string requestBody;
                using (var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8))
                {
                    requestBody = await reader.ReadToEndAsync();
                }

                var route = routes[path] as JsonObject;
                if (route is null)
                {
                    await SendAsync(ctx, new JsonObject { ["status"] = 404 });
                    return;
                }

                if (route["requireMethod"] is JsonNode method && ctx.Request.HttpMethod != method.GetValue<string>())
                {
                    await SendAsync(ctx, new JsonObject { ["status"] = 405 });
                    return;
                }

                if (route["requireAuthorization"] is JsonNode auth
                    && ctx.Request.Headers["Authorization"] != auth.GetValue<string>())
                {
                    await SendAsync(ctx, new JsonObject { ["status"] = 401 });
                    return;
                }

                if (route["requireBody"] is JsonNode body && requestBody != body.GetValue<string>())
                {
                    await SendAsync(ctx, new JsonObject { ["status"] = 400 });
                    return;
                }

                var response = route["sequence"] is JsonArray sequence
                    ? sequence[Math.Min(index, sequence.Count - 1)]!.AsObject()
                    : route;
                await SendAsync(ctx, response);
            }
            catch (Exception)
            {
                // client gave up or listener closed
            }
        }

        private static async Task SendAsync(HttpListenerContext ctx, JsonObject response)
        {
            if (response["delayMs"] is JsonNode delay && delay.GetValue<int>() > 0)
                await Task.Delay(delay.GetValue<int>());

            var raw = response["rawBody"]?.GetValue<string>()
                ?? (response["body"] is JsonNode payload ? payload.ToJsonString() : "{}");
            var bytes = Encoding.UTF8.GetBytes(raw);
            try
            {
                ctx.Response.StatusCode = response["status"]?.GetValue<int>() ?? 200;
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = bytes.Length;
                await ctx.Response.OutputStream.WriteAsync(bytes);
                ctx.Response.Close();
            }
            catch (Exception)
            {
                // client gave up
            }
        }
    }
}
