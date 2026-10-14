package authdogmcp

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Runs the shared vectors in ../conformance against a real local HTTP server.

type vector struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		BaseURLSuffix string `json:"baseUrlSuffix"`
		TimeoutMs     int    `json:"timeoutMs"`
	} `json:"config"`
	Upstream struct {
		Status  int             `json:"status"`
		Body    json.RawMessage `json:"body"`
		RawBody *string         `json:"rawBody"`
		DelayMs int             `json:"delayMs"`
		Drop    bool            `json:"drop"`
	} `json:"upstream"`
	Expect struct {
		Outcome  string `json:"outcome"`
		Requests *int   `json:"requests"`
		Request  *struct {
			Method        string `json:"method"`
			Path          string `json:"path"`
			Authorization string `json:"authorization"`
		} `json:"request"`
		AuthInfo *struct {
			Subject                *string  `json:"subject"`
			Username               *string  `json:"username"`
			Email                  **string `json:"email"`
			Scopes                 []string `json:"scopes"`
			HasExpiresAt           *bool    `json:"hasExpiresAt"`
			ExpiresInSecondsApprox *int     `json:"expiresInSecondsApprox"`
		} `json:"authInfo"`
		MessageMustNotContainToken *bool `json:"messageMustNotContainToken"`
	} `json:"expect"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "conformance", "vectors", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no conformance vectors found: %v", err)
	}
	var all []vector
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Vectors []vector `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all = append(all, doc.Vectors...)
	}
	return all
}

func TestConformanceVectors(t *testing.T) {
	for _, vec := range loadVectors(t) {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			type seenReq struct{ method, uri, auth string }
			var seenLive []seenReq
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seenLive = append(seenLive, seenReq{r.Method, r.RequestURI, r.Header.Get("Authorization")})
				mu.Unlock()
				if vec.Upstream.Drop {
					hj, _ := w.(http.Hijacker)
					conn, _, _ := hj.Hijack()
					conn.Close()
					return
				}
				if vec.Upstream.DelayMs > 0 {
					time.Sleep(time.Duration(vec.Upstream.DelayMs) * time.Millisecond)
				}
				status := vec.Upstream.Status
				if status == 0 {
					status = 200
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if vec.Upstream.RawBody != nil {
					_, _ = w.Write([]byte(*vec.Upstream.RawBody))
				} else if len(vec.Upstream.Body) > 0 {
					_, _ = w.Write(vec.Upstream.Body)
				} else {
					_, _ = w.Write([]byte("{}"))
				}
			}))
			defer srv.Close()
			defer func() { srv.CloseClientConnections() }()

			cfg := VerifierConfig{BaseURL: srv.URL + vec.Config.BaseURLSuffix}
			if vec.Config.TimeoutMs > 0 {
				cfg.Timeout = time.Duration(vec.Config.TimeoutMs) * time.Millisecond
			}
			info, err := NewVerifier(cfg).VerifyToken(context.Background(), vec.Token)

			var authErr *AuthenticationError
			var apiErr *APIError
			switch vec.Expect.Outcome {
			case "ok":
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if info.Token != vec.Token {
					t.Errorf("token mismatch")
				}
				if a := vec.Expect.AuthInfo; a != nil {
					if a.Subject != nil && info.Subject != *a.Subject {
						t.Errorf("subject = %q", info.Subject)
					}
					if a.Username != nil && info.Username != *a.Username {
						t.Errorf("username = %q", info.Username)
					}
					if a.Email != nil {
						want := ""
						if *a.Email != nil {
							want = **a.Email
						}
						if info.Email != want {
							t.Errorf("email = %q, want %q", info.Email, want)
						}
					}
					if a.Scopes != nil && len(info.Scopes) != len(a.Scopes) {
						t.Errorf("scopes = %v", info.Scopes)
					}
					if a.HasExpiresAt != nil && (info.ExpiresAt != nil) != *a.HasExpiresAt {
						t.Errorf("hasExpiresAt = %v", info.ExpiresAt != nil)
					}
					if a.ExpiresInSecondsApprox != nil && info.ExpiresAt != nil {
						delta := time.Until(*info.ExpiresAt).Seconds()
						if math.Abs(delta-float64(*a.ExpiresInSecondsApprox)) >= 5 {
							t.Errorf("expires in %.0fs, want ~%d", delta, *a.ExpiresInSecondsApprox)
						}
					}
				}
			case "authentication_error":
				if !errors.As(err, &authErr) {
					t.Fatalf("want AuthenticationError, got %v", err)
				}
			case "api_error":
				if !errors.As(err, &apiErr) {
					t.Fatalf("want APIError, got %v", err)
				}
			}

			mu.Lock()
			seen := append([]seenReq(nil), seenLive...)
			mu.Unlock()
			if vec.Expect.Requests != nil && len(seen) != *vec.Expect.Requests {
				t.Errorf("requests = %d, want %d", len(seen), *vec.Expect.Requests)
			}
			if r := vec.Expect.Request; r != nil && len(seen) > 0 {
				if r.Method != "" && seen[0].method != r.Method {
					t.Errorf("method = %s", seen[0].method)
				}
				if r.Path != "" && seen[0].uri != r.Path {
					t.Errorf("path = %s, want %s", seen[0].uri, r.Path)
				}
				if r.Authorization != "" && seen[0].auth != r.Authorization {
					t.Errorf("authorization = %s", seen[0].auth)
				}
			}
			mustNot := vec.Expect.MessageMustNotContainToken == nil || *vec.Expect.MessageMustNotContainToken
			if err != nil && mustNot && strings.TrimSpace(vec.Token) != "" && strings.Contains(err.Error(), vec.Token) {
				t.Errorf("error message contains the token: %v", err)
			}
		})
	}
}
