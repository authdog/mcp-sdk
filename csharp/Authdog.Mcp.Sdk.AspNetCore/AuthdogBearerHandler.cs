using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Authdog.Mcp.Sdk.AspNetCore
{
    /// <summary>
    /// ASP.NET Core authentication handler that verifies
    /// <c>Authorization: Bearer</c> tokens with an <see cref="AuthdogVerifier"/>.
    /// </summary>
    public sealed class AuthdogBearerHandler : AuthenticationHandler<AuthdogBearerOptions>
    {
        private const string FailureItemKey = "Authdog.Mcp.Sdk.AspNetCore.Failure";
        private const string BearerPrefix = "Bearer ";

        public AuthdogBearerHandler(
            IOptionsMonitor<AuthdogBearerOptions> options,
            ILoggerFactory logger,
            UrlEncoder encoder)
            : base(options, logger, encoder)
        {
        }

        protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var token = ExtractToken(Request.Headers[HeaderNames.Authorization].ToString());
            if (token is null)
                return AuthenticateResult.NoResult();

            var verify = ResolveVerifier();
            AuthInfo info;
            try
            {
                info = await verify(token, Context.RequestAborted).ConfigureAwait(false);
                if (Options.RequiredScopes.Count > 0)
                    Scopes.Require(info, Options.RequiredScopes);
            }
            catch (AuthdogException error)
            {
                var failure = Challenge.ForError(error, Options.ResourceMetadataUrl);
                if (failure is null)
                    throw;

                Context.Items[FailureItemKey] = failure;
                Logger.LogWarning("Authdog bearer verification failed ({ErrorType}), answering {Status}.", error.GetType().Name, failure.Status);
                return AuthenticateResult.Fail("Authdog bearer verification failed.");
            }

            Context.Items[AuthdogBearerDefaults.AuthInfoItemKey] = info;
            var principal = BuildPrincipal(info);
            return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
        }

        protected override Task HandleChallengeAsync(AuthenticationProperties properties)
        {
            ChallengeResult result;
            if (Context.Items.TryGetValue(FailureItemKey, out var stored) && stored is ChallengeResult failure)
                result = failure;
            else
                result = Challenge.Build(ChallengeKind.MissingToken, null, Options.ResourceMetadataUrl);

            Write(result);
            return Task.CompletedTask;
        }

        protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
        {
            Write(Challenge.Build(ChallengeKind.InsufficientScope, Options.RequiredScopes, Options.ResourceMetadataUrl));
            return Task.CompletedTask;
        }

        private void Write(ChallengeResult result)
        {
            if (Response.HasStarted)
                return;

            Response.StatusCode = result.Status;
            if (result.Header is not null)
                Response.Headers[HeaderNames.WWWAuthenticate] = result.Header;
        }

        private Func<string, CancellationToken, Task<AuthInfo>> ResolveVerifier()
        {
            if (Options.VerifyToken is not null)
                return Options.VerifyToken;

            var verifier = Options.Verifier ?? Context.RequestServices.GetService<AuthdogVerifier>();
            if (verifier is null)
            {
                throw new InvalidOperationException(
                    "No AuthdogVerifier is configured. Set AuthdogBearerOptions.Verifier or register an AuthdogVerifier in DI.");
            }

            return (value, cancellationToken) => verifier.VerifyTokenAsync(value, cancellationToken);
        }

        private static string? ExtractToken(string header)
        {
            if (header.Length <= BearerPrefix.Length
                || !header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            var token = header.Substring(BearerPrefix.Length).Trim();
            return token.Length == 0 ? null : token;
        }

        private ClaimsPrincipal BuildPrincipal(AuthInfo info)
        {
            var claims = new List<Claim>
            {
                new Claim(AuthdogBearerDefaults.SubjectClaimType, info.Subject),
                new Claim(AuthdogBearerDefaults.ClientIdClaimType, ResolveClientId(info)),
            };

            foreach (var scope in info.Scopes)
                claims.Add(new Claim(AuthdogBearerDefaults.ScopeClaimType, scope));

            if (!string.IsNullOrEmpty(info.Username))
                claims.Add(new Claim(AuthdogBearerDefaults.UsernameClaimType, info.Username));
            if (!string.IsNullOrEmpty(info.Email))
                claims.Add(new Claim(AuthdogBearerDefaults.EmailClaimType, info.Email));
            if (!string.IsNullOrEmpty(Options.Resource))
                claims.Add(new Claim(AuthdogBearerDefaults.ResourceClaimType, Options.Resource));

            var identity = new ClaimsIdentity(
                claims,
                Scheme.Name,
                AuthdogBearerDefaults.UsernameClaimType,
                ClaimsIdentity.DefaultRoleClaimType);
            return new ClaimsPrincipal(identity);
        }

        private static string ResolveClientId(AuthInfo info)
        {
            if (info.Claims is not null)
            {
                foreach (var name in new[] { "client_id", "azp" })
                {
                    if (info.Claims.TryGetValue(name, out var element)
                        && element.ValueKind == JsonValueKind.String)
                    {
                        var text = element.GetString();
                        if (!string.IsNullOrEmpty(text))
                            return text;
                    }
                }
            }

            return info.Subject;
        }
    }
}
