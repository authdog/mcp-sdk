package authdogmcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewConfigErrors(t *testing.T) {
	if _, err := New(VerifierConfig{BaseURL: "  "}); err == nil {
		t.Error("a blank BaseURL must fail")
	}
	if _, err := New(VerifierConfig{BaseURL: "http://x", Mode: ModeJWT}); err == nil {
		t.Error("mode jwt without issuer must fail")
	}
	if _, err := New(VerifierConfig{BaseURL: "http://x", Issuer: "https://i", Algorithms: []string{"HS256", "none"}}); err == nil {
		t.Error("algorithms without an asymmetric entry must fail")
	}
	if _, err := New(VerifierConfig{BaseURL: "http://x", Issuer: "https://i", Algorithms: []string{"HS256", "ES256"}}); err != nil {
		t.Errorf("HS256 is filtered out, ES256 remains: %v", err)
	}
	if _, err := New(VerifierConfig{BaseURL: "http://x", Mode: "bogus"}); err == nil {
		t.Error("unknown mode must fail")
	}
}

func TestContextCancellationOnJWKSFetch(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	v, err := New(VerifierConfig{BaseURL: srv.URL, Mode: ModeJWT, Issuer: "https://i", JWKSURI: srv.URL + "/jwks"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	// Header {"alg":"RS256","kid":"k"}, so the JWKS fetch is reached.
	token := "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln"
	start := time.Now()
	_, err = v.VerifyToken(ctx, token)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want APIError, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("cancellation did not abort the wait")
	}
}

func TestScopesFromClaimsHelpers(t *testing.T) {
	err := RequireScopes([]string{"a"}, []string{"a", "b", "b"})
	if !IsInsufficientScopeError(err) {
		t.Fatalf("got %v", err)
	}
	c, ok := ChallengeForError(err, "")
	if !ok || c.Status != 403 || c.Header != `Bearer error="insufficient_scope", scope="a b"` {
		t.Errorf("got %+v", c)
	}
	if c, ok := ChallengeForError(&APIError{Message: "x"}, "u"); !ok || c.Status != 503 || c.Header != "" {
		t.Errorf("got %+v", c)
	}
	if c, ok := ChallengeForError(&AuthenticationError{Message: "x"}, ""); !ok || c.Status != 401 {
		t.Errorf("got %+v", c)
	}
	if _, ok := ChallengeForError(errors.New("other"), ""); ok {
		t.Error("foreign error must not map")
	}
}
