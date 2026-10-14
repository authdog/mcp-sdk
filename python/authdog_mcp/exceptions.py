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


class InsufficientScopeError(AuthdogError):
    """Raised when a verified token lacks scopes a caller requires (HTTP 403)."""

    def __init__(self, missing_scopes, required_scopes):
        super().__init__("Insufficient scope: missing " + " ".join(missing_scopes))
        #: Scopes required but not granted, in the order they were required.
        self.missing_scopes = list(missing_scopes)
        #: Every scope that was required (deduplicated).
        self.required_scopes = list(required_scopes)
