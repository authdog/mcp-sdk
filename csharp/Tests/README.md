# Authdog MCP C# SDK Tests

This directory contains tests for the Authdog MCP C# SDK.

## Test Structure

- **AuthdogVerifierTests.cs**: Tests for the `AuthdogVerifier` class
  - Default options (10s timeout)
  - Successful verification and `AuthInfo` mapping (subject, username, email, scopes, expiry)
  - Request shape (bearer header, User-Agent, userinfo URL)
  - Authentication failures (401)
  - API errors (500, network errors, timeouts)

- **ExceptionTests.cs**: Tests for exception classes
  - `AuthdogException` base class
  - `AuthenticationException` for auth failures
  - `ApiException` for API errors
  - Exception inheritance and behavior

## Running Tests

### Prerequisites
- .NET 8.0 SDK or later
- NuGet package manager

### Commands

```bash
# Restore dependencies
dotnet restore

# Build the solution
dotnet build

# Run all tests
dotnet test

# Run tests with coverage
dotnet test --collect:"XPlat Code Coverage"

# Run specific test class
dotnet test --filter "AuthdogVerifierTests"

# Run tests with detailed output
dotnet test --verbosity normal
```

## Test Dependencies

- **xUnit**: Testing framework
- **Moq**: Mocking framework (mocks `HttpMessageHandler`; no live network)
- **FluentAssertions**: Fluent assertion library
- **coverlet.collector**: Code coverage collection

## Test Coverage

The tests cover:
- ✅ Verifier configuration defaults
- ✅ Successful userinfo responses and identity mapping
- ✅ Authentication failures (401 → `AuthenticationException`)
- ✅ API errors (500 → `ApiException`)
- ✅ Network errors and timeouts (→ `ApiException`)
- ✅ Request headers (Authorization, User-Agent)
- ✅ Exception handling and propagation
