using System;

namespace Authdog.Mcp.Sdk.Exceptions
{
    /// <summary>
    /// Exception thrown when authentication fails (e.g. an invalid or expired
    /// bearer token, returned for HTTP 401 responses)
    /// </summary>
    public class AuthenticationException : AuthdogException
    {
        public AuthenticationException(string message = "Authentication failed") : base(message)
        {
        }

        public AuthenticationException(string message, Exception innerException) : base(message, innerException)
        {
        }
    }
}
