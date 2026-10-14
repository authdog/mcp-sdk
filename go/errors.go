package authdogmcp

import "errors"

// AuthdogError represents the base error type for all Authdog MCP SDK errors
type AuthdogError struct {
	Message string
}

func (e *AuthdogError) Error() string {
	return e.Message
}

// AuthenticationError represents authentication failures (e.g. an invalid or
// expired bearer token, returned for HTTP 401 responses)
type AuthenticationError struct {
	Message string
}

func (e *AuthenticationError) Error() string {
	return e.Message
}

// APIError represents API request failures (non-2xx responses other than 401,
// or transport-level errors)
type APIError struct {
	Message string
}

func (e *APIError) Error() string {
	return e.Message
}

// InsufficientScopeError is returned by RequireScopes when the token was not
// granted every required scope. It maps to HTTP 403.
type InsufficientScopeError struct {
	Message string
	// MissingScopes are the required scopes the token lacks, in required
	// order and deduplicated.
	MissingScopes []string
	// RequiredScopes are all the scopes the resource requires, deduplicated.
	RequiredScopes []string
}

func (e *InsufficientScopeError) Error() string {
	return e.Message
}

// IsAuthenticationError reports whether err is (or wraps) an *AuthenticationError.
func IsAuthenticationError(err error) bool {
	var target *AuthenticationError
	return errors.As(err, &target)
}

// IsAPIError reports whether err is (or wraps) an *APIError.
func IsAPIError(err error) bool {
	var target *APIError
	return errors.As(err, &target)
}

// IsAuthdogError reports whether err is (or wraps) an *AuthdogError.
func IsAuthdogError(err error) bool {
	var target *AuthdogError
	return errors.As(err, &target)
}

// IsInsufficientScopeError reports whether err is (or wraps) an
// *InsufficientScopeError.
func IsInsufficientScopeError(err error) bool {
	var target *InsufficientScopeError
	return errors.As(err, &target)
}
