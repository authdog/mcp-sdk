using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.AspNetCore;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Authdog.Mcp.Sdk.AspNetCore.Tests
{
    internal static class TestApp
    {
        public const string ResourceMetadataUrl = "https://mcp.example.com/.well-known/oauth-protected-resource";

        /// <summary>Fake verifier: maps well-known test tokens to outcomes.</summary>
        public static Task<AuthInfo> FakeVerify(string token, System.Threading.CancellationToken cancellationToken)
        {
            switch (token)
            {
                case "good":
                    return Task.FromResult(new AuthInfo
                    {
                        Token = token,
                        Subject = "user-1",
                        Username = "alice",
                        Email = "alice@example.com",
                        Scopes = new[] { "read", "write" },
                    });
                case "limited":
                    return Task.FromResult(new AuthInfo
                    {
                        Token = token,
                        Subject = "user-2",
                        Username = "bob",
                        Scopes = new[] { "read" },
                    });
                case "down":
                    return Task.FromException<AuthInfo>(new ApiException("upstream unavailable"));
                default:
                    return Task.FromException<AuthInfo>(new AuthenticationException("rejected"));
            }
        }

        public static async Task<IHost> StartAsync(
            Action<AuthdogBearerOptions>? configure = null,
            Action<IServiceCollection>? services = null,
            Action<IEndpointRouteBuilder>? endpoints = null)
        {
            var host = new HostBuilder()
                .ConfigureWebHost(web =>
                {
                    web.UseTestServer();
                    web.ConfigureServices(s =>
                    {
                        s.AddLogging();
                        s.AddRouting();
                        s.AddAuthentication(AuthdogBearerDefaults.AuthenticationScheme)
                            .AddAuthdogBearer(options =>
                            {
                                options.VerifyToken = FakeVerify;
                                options.ResourceMetadataUrl = ResourceMetadataUrl;
                                configure?.Invoke(options);
                            });
                        s.AddAuthorization(o =>
                        {
                            o.AddPolicy("admin", p => p.RequireAuthenticatedUser().RequireAuthdogScope("admin"));
                        });
                        services?.Invoke(s);
                    });
                    web.Configure(app =>
                    {
                        app.UseRouting();
                        app.UseAuthentication();
                        app.UseAuthorization();
                        app.UseEndpoints(e =>
                        {
                            e.MapGet("/whoami", (HttpContext context) =>
                            {
                                var user = context.User;
                                return Results.Json(new
                                {
                                    sub = user.FindFirst("sub")?.Value,
                                    clientId = user.FindFirst("client_id")?.Value,
                                    username = user.FindFirst("username")?.Value,
                                    email = user.FindFirst("email")?.Value,
                                    name = user.Identity?.Name,
                                    scopes = user.FindAll("scope").Select(c => c.Value).ToArray(),
                                    infoSubject = context.GetAuthdogAuthInfo()?.Subject,
                                });
                            }).RequireAuthorization();

                            e.MapGet("/admin", () => Results.Ok("admin")).RequireAuthorization("admin");
                            endpoints?.Invoke(e);
                        });
                    });
                })
                .Build();

            await host.StartAsync();
            return host;
        }
    }
}
