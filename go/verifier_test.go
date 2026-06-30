package authdogmcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewVerifier(t *testing.T) {
	tests := []struct {
		name   string
		config VerifierConfig
	}{
		{
			name:   "default timeout",
			config: VerifierConfig{BaseURL: "https://api.authdog.com"},
		},
		{
			name:   "custom timeout",
			config: VerifierConfig{BaseURL: "https://api.authdog.com", Timeout: 30 * time.Second},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewVerifier(tt.config)
			if got.baseURL != tt.config.BaseURL {
				t.Errorf("NewVerifier() baseURL = %v, want %v", got.baseURL, tt.config.BaseURL)
			}
			if got.httpClient == nil {
				t.Error("NewVerifier() httpClient should not be nil")
			}
		})
	}
}

func TestVerifier_VerifyToken_Success(t *testing.T) {
	emailType := "work"
	mockResponse := UserInfoResponse{
		Meta:    Meta{Code: 200, Message: "OK"},
		Session: Session{RemainingSeconds: 3600},
		User: User{
			ID:          "user-123",
			UserName:    "jane",
			DisplayName: "Jane Doe",
			Emails: []Email{
				{ID: "e1", Value: "jane@example.com", Type: &emailType},
				{ID: "e2", Value: "secondary@example.com"},
			},
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/userinfo" {
			t.Errorf("Expected path /v1/userinfo, got %s", r.URL.Path)
		}
		if r.Method != http.MethodGet {
			t.Errorf("Expected GET method, got %s", r.Method)
		}
		if r.Header.Get("User-Agent") != "authdog-mcp-go-sdk/0.1.0" {
			t.Errorf("Expected User-Agent authdog-mcp-go-sdk/0.1.0, got %s", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Expected Authorization Bearer test-token, got %s", r.Header.Get("Authorization"))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(mockResponse); err != nil {
			t.Errorf("Failed to encode response: %v", err)
		}
	}))
	defer server.Close()

	v := NewVerifier(VerifierConfig{BaseURL: server.URL})

	before := time.Now()
	info, err := v.VerifyToken(context.Background(), "test-token")
	after := time.Now()

	if err != nil {
		t.Fatalf("VerifyToken() error = %v, want nil", err)
	}
	if info.Token != "test-token" {
		t.Errorf("AuthInfo.Token = %v, want test-token", info.Token)
	}
	if info.Subject != "user-123" {
		t.Errorf("AuthInfo.Subject = %v, want user-123", info.Subject)
	}
	if info.Username != "jane" {
		t.Errorf("AuthInfo.Username = %v, want jane", info.Username)
	}
	if info.Email != "jane@example.com" {
		t.Errorf("AuthInfo.Email = %v, want jane@example.com", info.Email)
	}
	if len(info.Scopes) != 0 {
		t.Errorf("AuthInfo.Scopes = %v, want empty", info.Scopes)
	}
	if info.ExpiresAt == nil {
		t.Fatal("AuthInfo.ExpiresAt = nil, want non-nil")
	}
	// ExpiresAt should be ~now + 3600s.
	wantMin := before.Add(3600 * time.Second)
	wantMax := after.Add(3600 * time.Second)
	if info.ExpiresAt.Before(wantMin) || info.ExpiresAt.After(wantMax) {
		t.Errorf("AuthInfo.ExpiresAt = %v, want between %v and %v", info.ExpiresAt, wantMin, wantMax)
	}
	if info.User.ID != "user-123" {
		t.Errorf("AuthInfo.User.ID = %v, want user-123", info.User.ID)
	}
}

func TestVerifier_VerifyToken_NoEmailNoSession(t *testing.T) {
	mockResponse := UserInfoResponse{
		Meta: Meta{Code: 200, Message: "OK"},
		User: User{ID: "user-456", UserName: "bob"},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(mockResponse); err != nil {
			t.Errorf("Failed to encode response: %v", err)
		}
	}))
	defer server.Close()

	v := NewVerifier(VerifierConfig{BaseURL: server.URL})

	info, err := v.VerifyToken(context.Background(), "test-token")
	if err != nil {
		t.Fatalf("VerifyToken() error = %v, want nil", err)
	}
	if info.Email != "" {
		t.Errorf("AuthInfo.Email = %v, want empty", info.Email)
	}
	if info.ExpiresAt != nil {
		t.Errorf("AuthInfo.ExpiresAt = %v, want nil", info.ExpiresAt)
	}
}

func TestVerifier_VerifyToken_Unauthorized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	v := NewVerifier(VerifierConfig{BaseURL: server.URL})

	_, err := v.VerifyToken(context.Background(), "invalid-token")
	if err == nil {
		t.Fatal("VerifyToken() error = nil, want AuthenticationError")
	}
	if !IsAuthenticationError(err) {
		t.Errorf("VerifyToken() error type = %T, want *AuthenticationError", err)
	}
	if !strings.Contains(err.Error(), "Unauthorized - invalid or expired token") {
		t.Errorf("VerifyToken() error message = %v, want to contain 'Unauthorized - invalid or expired token'", err.Error())
	}
}

func TestVerifier_VerifyToken_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		if _, err := w.Write([]byte("boom")); err != nil {
			t.Errorf("Failed to write response: %v", err)
		}
	}))
	defer server.Close()

	v := NewVerifier(VerifierConfig{BaseURL: server.URL})

	_, err := v.VerifyToken(context.Background(), "test-token")
	if err == nil {
		t.Fatal("VerifyToken() error = nil, want APIError")
	}
	if !IsAPIError(err) {
		t.Errorf("VerifyToken() error type = %T, want *APIError", err)
	}
	if !strings.Contains(err.Error(), "HTTP error 500") {
		t.Errorf("VerifyToken() error message = %v, want to contain 'HTTP error 500'", err.Error())
	}
}

func TestVerifier_VerifyToken_TransportError(t *testing.T) {
	v := NewVerifier(VerifierConfig{
		BaseURL: "http://invalid-url-that-does-not-exist.invalid",
		Timeout: 1 * time.Millisecond,
	})

	_, err := v.VerifyToken(context.Background(), "test-token")
	if err == nil {
		t.Fatal("VerifyToken() error = nil, want APIError")
	}
	if !IsAPIError(err) {
		t.Errorf("VerifyToken() error type = %T, want *APIError", err)
	}
	if !strings.Contains(err.Error(), "request failed") {
		t.Errorf("VerifyToken() error message = %v, want to contain 'request failed'", err.Error())
	}
}

func TestVerifier_VerifyToken_ContextCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	v := NewVerifier(VerifierConfig{BaseURL: server.URL, Timeout: 1 * time.Second})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := v.VerifyToken(ctx, "test-token")
	if err == nil {
		t.Fatal("VerifyToken() error = nil, want context cancelled error")
	}
	if !IsAPIError(err) {
		t.Errorf("VerifyToken() error type = %T, want *APIError", err)
	}
	if !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("VerifyToken() error message = %v, want to contain 'context canceled'", err.Error())
	}
}
