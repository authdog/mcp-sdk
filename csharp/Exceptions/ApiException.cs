using System;

namespace Authdog.Mcp.Sdk.Exceptions
{
    /// <summary>
    /// Exception thrown when API requests fail (non-2xx responses other than
    /// 401, or transport-level errors)
    /// </summary>
    public class ApiException : AuthdogException
    {
        public ApiException(string message = "API request failed") : base(message)
        {
        }

        public ApiException(string message, Exception innerException) : base(message, innerException)
        {
        }
    }
}
