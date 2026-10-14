using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;
using FluentAssertions;
using Moq;
using Moq.Protected;
using Xunit;

namespace Authdog.Mcp.Sdk.Tests
{
    public class AuthdogVerifierTests
    {
        private const string BaseUrl = "https://api.authdog.com";

        private static (AuthdogVerifier verifier, Mock<HttpMessageHandler> handler) CreateVerifier()
        {
            var handler = new Mock<HttpMessageHandler>();
            var httpClient = new HttpClient(handler.Object);
            var verifier = new AuthdogVerifier(new AuthdogVerifierOptions { BaseUrl = BaseUrl }, httpClient);
            return (verifier, handler);
        }

        private static void SetupResponse(Mock<HttpMessageHandler> handler, HttpResponseMessage response)
        {
            handler
                .Protected()
                .Setup<Task<HttpResponseMessage>>(
                    "SendAsync",
                    ItExpr.IsAny<HttpRequestMessage>(),
                    ItExpr.IsAny<CancellationToken>())
                .ReturnsAsync(response);
        }

        private static void SetupException(Mock<HttpMessageHandler> handler, Exception exception)
        {
            handler
                .Protected()
                .Setup<Task<HttpResponseMessage>>(
                    "SendAsync",
                    ItExpr.IsAny<HttpRequestMessage>(),
                    ItExpr.IsAny<CancellationToken>())
                .ThrowsAsync(exception);
        }

        [Fact]
        public void Constructor_DefaultOptions_UsesTenSecondTimeout()
        {
            // Arrange & Act
            var options = new AuthdogVerifierOptions { BaseUrl = BaseUrl };

            // Assert
            options.Timeout.Should().Be(TimeSpan.FromSeconds(10));
        }

        [Fact]
        public async Task VerifyTokenAsync_WithValidToken_MapsAuthInfo()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            var userInfo = new UserInfoResponse
            {
                Meta = new Meta { Code = 200, Message = "OK" },
                Session = new Session { RemainingSeconds = 3600 },
                User = new User
                {
                    Id = "user-123",
                    UserName = "jdoe",
                    DisplayName = "Jane Doe",
                    Emails =
                    {
                        new Email { Id = "e1", Value = "jane@example.com", Type = "work" },
                        new Email { Id = "e2", Value = "jane.alt@example.com" },
                    },
                },
            };

            var json = JsonSerializer.Serialize(userInfo);
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            SetupResponse(handler, response);

            var before = DateTimeOffset.UtcNow;

            // Act
            var result = await verifier.VerifyTokenAsync("valid-token");

            // Assert
            result.Should().NotBeNull();
            result.Token.Should().Be("valid-token");
            result.Subject.Should().Be("user-123");
            result.Username.Should().Be("jdoe");
            result.Email.Should().Be("jane@example.com");
            result.Scopes.Should().BeEmpty();
            result.User!.DisplayName.Should().Be("Jane Doe");
            result.ExpiresAt.Should().NotBeNull();
            result.ExpiresAt!.Value.Should().BeCloseTo(before.AddSeconds(3600), TimeSpan.FromSeconds(5));
        }

        [Fact]
        public async Task VerifyTokenAsync_WithNoEmails_LeavesEmailNull()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            var userInfo = new UserInfoResponse
            {
                User = new User { Id = "user-123", UserName = "jdoe" },
            };

            var json = JsonSerializer.Serialize(userInfo);
            SetupResponse(handler, new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });

            // Act
            var result = await verifier.VerifyTokenAsync("valid-token");

            // Assert
            result.Email.Should().BeNull();
            result.ExpiresAt.Should().BeNull();
        }

        [Fact]
        public async Task VerifyTokenAsync_SendsBearerHeaderAndUserAgent()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            var json = JsonSerializer.Serialize(new UserInfoResponse());

            HttpRequestMessage? capturedRequest = null;
            handler
                .Protected()
                .Setup<Task<HttpResponseMessage>>(
                    "SendAsync",
                    ItExpr.IsAny<HttpRequestMessage>(),
                    ItExpr.IsAny<CancellationToken>())
                .Callback<HttpRequestMessage, CancellationToken>((request, _) => capturedRequest = request)
                .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json"),
                });

            // Act
            await verifier.VerifyTokenAsync("access-token");

            // Assert
            capturedRequest.Should().NotBeNull();
            capturedRequest!.RequestUri!.ToString().Should().Be($"{BaseUrl}/v1/userinfo");
            capturedRequest.Headers.GetValues("Authorization").Should().ContainSingle()
                .Which.Should().Be("Bearer access-token");
            capturedRequest.Headers.GetValues("User-Agent").Should().ContainSingle()
                .Which.Should().Be("authdog-mcp-csharp-sdk/0.1.0");
        }

        [Fact]
        public async Task VerifyTokenAsync_WithUnauthorized_ThrowsAuthenticationException()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            SetupResponse(handler, new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("Unauthorized", Encoding.UTF8, "application/json"),
            });

            // Act & Assert
            var exception = await Assert.ThrowsAsync<AuthenticationException>(
                () => verifier.VerifyTokenAsync("invalid-token"));
            exception.Message.Should().Be("Unauthorized - invalid or expired token");
        }

        [Fact]
        public async Task VerifyTokenAsync_WithServerError_ThrowsApiException()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            SetupResponse(handler, new HttpResponseMessage(HttpStatusCode.InternalServerError)
            {
                Content = new StringContent("Internal Server Error", Encoding.UTF8, "application/json"),
            });

            // Act & Assert
            var exception = await Assert.ThrowsAsync<ApiException>(
                () => verifier.VerifyTokenAsync("token"));
            exception.Message.Should().Be("HTTP error 500: Internal Server Error");
        }

        [Fact]
        public async Task VerifyTokenAsync_WithHttpRequestException_ThrowsApiException()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            SetupException(handler, new HttpRequestException("Network error"));

            // Act & Assert
            var exception = await Assert.ThrowsAsync<ApiException>(
                () => verifier.VerifyTokenAsync("token"));
            exception.Message.Should().Be("Request failed: Network error");
            exception.InnerException.Should().BeOfType<HttpRequestException>();
        }

        [Fact]
        public async Task VerifyTokenAsync_WithTimeout_ThrowsApiException()
        {
            // Arrange
            var (verifier, handler) = CreateVerifier();
            SetupException(handler, new TaskCanceledException("Request timeout"));

            // Act & Assert
            var exception = await Assert.ThrowsAsync<ApiException>(
                () => verifier.VerifyTokenAsync("token"));
            exception.Message.Should().Be("Request timeout: Request timeout");
            exception.InnerException.Should().BeOfType<TaskCanceledException>();
        }
    }
}
