package authdogmcp

import (
	"errors"
	"testing"
)

func TestAuthdogError(t *testing.T) {
	err := &AuthdogError{Message: "test error"}
	if err.Error() != "test error" {
		t.Errorf("AuthdogError.Error() = %v, want 'test error'", err.Error())
	}
}

func TestAuthenticationError(t *testing.T) {
	err := &AuthenticationError{Message: "authentication failed"}
	if err.Error() != "authentication failed" {
		t.Errorf("AuthenticationError.Error() = %v, want 'authentication failed'", err.Error())
	}
}

func TestAPIError(t *testing.T) {
	err := &APIError{Message: "API request failed"}
	if err.Error() != "API request failed" {
		t.Errorf("APIError.Error() = %v, want 'API request failed'", err.Error())
	}
}

func TestIsAuthenticationError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "AuthenticationError",
			err:  &AuthenticationError{Message: "auth failed"},
			want: true,
		},
		{
			name: "APIError",
			err:  &APIError{Message: "api failed"},
			want: false,
		},
		{
			name: "AuthdogError",
			err:  &AuthdogError{Message: "base error"},
			want: false,
		},
		{
			name: "standard error",
			err:  errors.New("standard error"),
			want: false,
		},
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsAuthenticationError(tt.err)
			if got != tt.want {
				t.Errorf("IsAuthenticationError() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAPIError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "APIError",
			err:  &APIError{Message: "api failed"},
			want: true,
		},
		{
			name: "AuthenticationError",
			err:  &AuthenticationError{Message: "auth failed"},
			want: false,
		},
		{
			name: "AuthdogError",
			err:  &AuthdogError{Message: "base error"},
			want: false,
		},
		{
			name: "standard error",
			err:  errors.New("standard error"),
			want: false,
		},
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsAPIError(tt.err)
			if got != tt.want {
				t.Errorf("IsAPIError() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAuthdogError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "AuthdogError",
			err:  &AuthdogError{Message: "base error"},
			want: true,
		},
		{
			name: "AuthenticationError",
			err:  &AuthenticationError{Message: "auth failed"},
			want: false,
		},
		{
			name: "APIError",
			err:  &APIError{Message: "api failed"},
			want: false,
		},
		{
			name: "standard error",
			err:  errors.New("standard error"),
			want: false,
		},
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsAuthdogError(tt.err)
			if got != tt.want {
				t.Errorf("IsAuthdogError() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestErrorTypes(t *testing.T) {
	// Test that error types implement the error interface
	var _ error = (*AuthdogError)(nil)
	var _ error = (*AuthenticationError)(nil)
	var _ error = (*APIError)(nil)
}
