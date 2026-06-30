package authdogmcp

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

// Helper functions to check error types
func IsAuthenticationError(err error) bool {
	_, ok := err.(*AuthenticationError)
	return ok
}

func IsAPIError(err error) bool {
	_, ok := err.(*APIError)
	return ok
}

func IsAuthdogError(err error) bool {
	_, ok := err.(*AuthdogError)
	return ok
}
