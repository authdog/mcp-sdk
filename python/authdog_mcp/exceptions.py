"""Custom exceptions for Authdog MCP SDK."""


class AuthdogError(Exception):
    """Base exception for all Authdog MCP SDK errors."""
    pass


class AuthenticationError(AuthdogError):
    """Raised when authentication fails."""
    pass


class APIError(AuthdogError):
    """Raised when API requests fail."""
    pass
