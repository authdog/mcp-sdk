using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.AspNetCore;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;
using Xunit;

namespace Authdog.Mcp.Sdk.AspNetCore.Tests
{
    [McpServerToolType]
    public static class EchoTools
    {
        [McpServerTool, Description("Echoes the message back.")]
        public static string Echo(string message) => message;
    }

    /// <summary>
    /// Runs the real official <c>ModelContextProtocol.AspNetCore</c> endpoint
    /// (<c>MapMcp()</c>) behind <c>RequireAuthorization()</c> with the Authdog
    /// scheme: one authenticated and one unauthenticated call.
    /// </summary>
    public class McpEndpointTests
    {
        private const string InitializeBody =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{" +
            "\"protocolVersion\":\"2025-03-26\",\"capabilities\":{}," +
            "\"clientInfo\":{\"name\":\"authdog-test\",\"version\":\"1.0.0\"}}}";

        private static async Task<HttpResponseMessage> PostInitializeAsync(HttpClient client, string? authorization)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
            {
                Content = new StringContent(InitializeBody, Encoding.UTF8, "application/json"),
            };
            request.Headers.TryAddWithoutValidation("Accept", "application/json, text/event-stream");
            if (authorization is not null)
                request.Headers.TryAddWithoutValidation("Authorization", authorization);

            // Do not read the (possibly streamed) body: the status is what we assert.
            return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        }

        private static Task<Microsoft.Extensions.Hosting.IHost> StartAsync() =>
            TestApp.StartAsync(
                services: s => s.AddMcpServer()
                    .WithHttpTransport(o => o.Stateless = true)
                    .WithTools<EchoTools>(),
                endpoints: e => e.MapMcp("/mcp").RequireAuthorization());

        [Fact]
        public async Task Unauthenticated_mcp_call_is_401_with_challenge()
        {
            using var host = await StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await PostInitializeAsync(client, null);

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            response.Headers.NonValidated.TryGetValues("WWW-Authenticate", out var values).Should().BeTrue();
            values.ToString().Should().StartWith("Bearer");
        }

        [Fact]
        public async Task Authenticated_mcp_call_reaches_the_mcp_server()
        {
            using var host = await StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await PostInitializeAsync(client, "Bearer good");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
        }
    }
}
