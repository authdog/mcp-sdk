using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.AspNetCore;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Xunit;

namespace Authdog.Mcp.Sdk.AspNetCore.Tests
{
    public class AuthdogBearerTests
    {
        private static string WwwAuthenticate(HttpResponseMessage response) =>
            response.Headers.NonValidated.TryGetValues("WWW-Authenticate", out var values)
                ? values.ToString()
                : string.Empty;

        private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string path, string? authorization)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            if (authorization is not null)
                request.Headers.TryAddWithoutValidation("Authorization", authorization);
            return await client.SendAsync(request);
        }

        [Fact]
        public async Task Authenticated_request_exposes_identity()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", "Bearer good");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var root = json.RootElement;
            root.GetProperty("sub").GetString().Should().Be("user-1");
            root.GetProperty("clientId").GetString().Should().Be("user-1");
            root.GetProperty("username").GetString().Should().Be("alice");
            root.GetProperty("name").GetString().Should().Be("alice");
            root.GetProperty("email").GetString().Should().Be("alice@example.com");
            root.GetProperty("infoSubject").GetString().Should().Be("user-1");
            root.GetProperty("scopes").EnumerateArray().Select(e => e.GetString())
                .Should().Equal("read", "write");
        }

        [Fact]
        public async Task Scheme_name_is_case_insensitive()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", "bearer good");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
        }

        [Fact]
        public async Task Rejected_token_is_401_invalid_token()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", "Bearer nope");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            WwwAuthenticate(response).Should().Be(
                "Bearer error=\"invalid_token\", resource_metadata=\"" + TestApp.ResourceMetadataUrl + "\"");
        }

        [Fact]
        public async Task Missing_header_is_401_bearer_challenge()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", null);

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            WwwAuthenticate(response).Should().Be(
                "Bearer resource_metadata=\"" + TestApp.ResourceMetadataUrl + "\"");
        }

        [Theory]
        [InlineData("Basic dXNlcjpwYXNz")]
        [InlineData("Bearer")]
        [InlineData("Bearer    ")]
        public async Task Malformed_header_is_401_bearer_challenge(string authorization)
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", authorization);

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            WwwAuthenticate(response).Should().StartWith("Bearer");
            WwwAuthenticate(response).Should().NotContain("error=");
        }

        [Fact]
        public async Task Challenge_omits_resource_metadata_when_not_configured()
        {
            using var host = await TestApp.StartAsync(o => o.ResourceMetadataUrl = null);
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", "Bearer nope");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            WwwAuthenticate(response).Should().Be("Bearer error=\"invalid_token\"");
        }

        [Fact]
        public async Task Api_error_is_503_without_challenge()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/whoami", "Bearer down");

            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            response.Headers.Contains("WWW-Authenticate").Should().BeFalse();
        }

        [Fact]
        public async Task Required_scopes_option_is_403_insufficient_scope_with_scope_list()
        {
            using var host = await TestApp.StartAsync(o => o.RequiredScopes.Add("admin"));
            using var client = host.GetTestServer().CreateClient();

            // "limited" lacks admin: the handler itself rejects with 403.
            using var response = await GetAsync(client, "/admin", "Bearer limited");

            response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
            WwwAuthenticate(response).Should().Be(
                "Bearer error=\"insufficient_scope\", scope=\"admin\", resource_metadata=\"" + TestApp.ResourceMetadataUrl + "\"");
        }

        [Fact]
        public async Task Authorization_policy_failure_is_403_insufficient_scope()
        {
            using var host = await TestApp.StartAsync();
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/admin", "Bearer good");

            response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
            WwwAuthenticate(response).Should().Be(
                "Bearer error=\"insufficient_scope\", resource_metadata=\"" + TestApp.ResourceMetadataUrl + "\"");
        }

        [Fact]
        public async Task Resource_option_is_reported_as_claim()
        {
            using var host = await TestApp.StartAsync(
                o => o.Resource = "https://mcp.example.com/mcp",
                endpoints: e => e.MapGet("/resource", (Microsoft.AspNetCore.Http.HttpContext c) =>
                    c.User.FindFirst("resource")?.Value).RequireAuthorization());
            using var client = host.GetTestServer().CreateClient();

            using var response = await GetAsync(client, "/resource", "Bearer good");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            (await response.Content.ReadAsStringAsync()).Should().Be("https://mcp.example.com/mcp");
        }
    }
}
