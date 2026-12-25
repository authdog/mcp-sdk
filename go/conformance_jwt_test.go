package authdogmcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Runs the jwt tier in ../conformance/jwt against a real local HTTP server.

type jwtResponse struct {
	Status  int             `json:"status"`
	Body    json.RawMessage `json:"body"`
	RawBody *string         `json:"rawBody"`
	DelayMs int             `json:"delayMs"`
}

type jwtRoute struct {
	jwtResponse
	Sequence             []jwtResponse `json:"sequence"`
	RequireAuthorization string        `json:"requireAuthorization"`
	RequireBody          *string       `json:"requireBody"`
	RequireMethod        string        `json:"requireMethod"`
}

type jwtExpect struct {
	Outcome  string `json:"outcome"`
	AuthInfo *struct {
		Subject        *string   `json:"subject"`
		Username       *string   `json:"username"`
		Email          **string  `json:"email"`
		Scopes         *[]string `json:"scopes"`
		HasExpiresAt   *bool     `json:"hasExpiresAt"`
		ExpiresAtEpoch *int64    `json:"expiresAtEpoch"`
	} `json:"authInfo"`
	RequestsTo map[string]int `json:"requestsTo"`
}

type jwtVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Token       string `json:"token"`
	Concurrent  int    `json:"concurrent"`
	Config      struct {
		Mode                 string `json:"mode"`
		Issuer               string `json:"issuer"`
		Audience             string `json:"audience"`
		JWKSURI              string `json:"jwksUri"`
		NowEpoch             *int64 `json:"nowEpoch"`
		ClockSkewSeconds     *int   `json:"clockSkewSeconds"`
		MaxRetries           int    `json:"maxRetries"`
		RetryBaseDelayMs     int    `json:"retryBaseDelayMs"`
		JWKSCacheSeconds     int    `json:"jwksCacheSeconds"`
		JWKSCooldownSeconds  int    `json:"jwksCooldownSeconds"`
		UserinfoCacheSeconds int    `json:"userinfoCacheSeconds"`
		Introspection        *struct {
			Endpoint     string `json:"endpoint"`
			ClientID     string `json:"clientId"`
			ClientSecret string `json:"clientSecret"`
		} `json:"introspection"`
	} `json:"config"`
	Upstream struct {
		Routes map[string]jwtRoute `json:"routes"`
	} `json:"upstream"`
	Expect *jwtExpect `json:"expect"`
	Steps  []struct {
		Token          string    `json:"token"`
		AdvanceSeconds int       `json:"advanceSeconds"`
		Expect         jwtExpect `json:"expect"`
	} `json:"steps"`
	ExpectAfter *struct {
		RequestsTo map[string]int `json:"requestsTo"`
	} `json:"expectAfter"`
}

func loadJWTVectors(t *testing.T) []jwtVector {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "conformance", "jwt", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no jwt vectors found: %v", err)
	}
	var all []jwtVector
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Vectors []jwtVector `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all = append(all, doc.Vectors...)
	}
	return all
}

func TestConformanceJWT(t *testing.T) {
	vectors := loadJWTVectors(t)
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, vec := range vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			var mu sync.Mutex
			hits := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				index := hits[r.URL.Path]
				hits[r.URL.Path] = index + 1
				mu.Unlock()
				bodyBytes, _ := io.ReadAll(r.Body)
				send := func(resp jwtResponse) {
					if resp.DelayMs > 0 {
						time.Sleep(time.Duration(resp.DelayMs) * time.Millisecond)
					}
					w.Header().Set("Content-Type", "application/json")
					status := resp.Status
					if status == 0 {
						status = 200
					}
					w.WriteHeader(status)
					switch {
					case resp.RawBody != nil:
						_, _ = w.Write([]byte(*resp.RawBody))
					case len(resp.Body) > 0:
						_, _ = w.Write([]byte(strings.ReplaceAll(string(resp.Body), "{{base}}", "http://"+r.Host)))
					default:
						_, _ = w.Write([]byte("{}"))
					}
				}
				route, ok := vec.Upstream.Routes[r.URL.Path]
				switch {
				case !ok:
					send(jwtResponse{Status: 404})
				case route.RequireMethod != "" && r.Method != route.RequireMethod:
					send(jwtResponse{Status: 405})
				case route.RequireAuthorization != "" && r.Header.Get("Authorization") != route.RequireAuthorization:
					send(jwtResponse{Status: 401})
				case route.RequireBody != nil && string(bodyBytes) != *route.RequireBody:
					send(jwtResponse{Status: 400})
				case len(route.Sequence) > 0:
					i := index
					if i >= len(route.Sequence) {
						i = len(route.Sequence) - 1
					}
					send(route.Sequence[i])
				default:
					send(route.jwtResponse)
				}
			}))
			defer srv.Close()

			c := vec.Config
			sub := func(s string) string { return strings.ReplaceAll(s, "{{base}}", srv.URL) }
			var clockMu sync.Mutex
			clock := time.Now()
			if c.NowEpoch != nil {
				clock = time.Unix(*c.NowEpoch, 0)
			}
			cfg := VerifierConfig{
				BaseURL:          srv.URL,
				Mode:             Mode(c.Mode),
				Issuer:           sub(c.Issuer),
				Audience:         c.Audience,
				JWKSURI:          sub(c.JWKSURI),
				MaxRetries:       c.MaxRetries,
				RetryBaseDelay:   time.Duration(c.RetryBaseDelayMs) * time.Millisecond,
				JWKSCacheTTL:     time.Duration(c.JWKSCacheSeconds) * time.Second,
				JWKSCooldown:     time.Duration(c.JWKSCooldownSeconds) * time.Second,
				UserinfoCacheTTL: time.Duration(c.UserinfoCacheSeconds) * time.Second,
				Now: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			}
			if c.ClockSkewSeconds != nil {
				cfg.ClockSkew = time.Duration(*c.ClockSkewSeconds) * time.Second
				if *c.ClockSkewSeconds == 0 {
					cfg.ClockSkew = -1
				}
			}
			if c.Introspection != nil {
				cfg.Introspection = &IntrospectionConfig{
					Endpoint:     sub(c.Introspection.Endpoint),
					ClientID:     c.Introspection.ClientID,
					ClientSecret: c.Introspection.ClientSecret,
				}
			}
			verifier, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}

			check := func(token string, want jwtExpect) {
				info, err := verifier.VerifyToken(context.Background(), token)
				var authErr *AuthenticationError
				var apiErr *APIError
				switch want.Outcome {
				case "ok":
					if err != nil {
						t.Errorf("unexpected error: %v", err)
						return
					}
					a := want.AuthInfo
					if a == nil {
						break
					}
					if a.Subject != nil && info.Subject != *a.Subject {
						t.Errorf("subject = %q", info.Subject)
					}
					if a.Username != nil && info.Username != *a.Username {
						t.Errorf("username = %q", info.Username)
					}
					if a.Email != nil {
						wantEmail := ""
						if *a.Email != nil {
							wantEmail = **a.Email
						}
						if info.Email != wantEmail {
							t.Errorf("email = %q, want %q", info.Email, wantEmail)
						}
					}
					if a.Scopes != nil {
						got := info.Scopes
						if got == nil {
							got = []string{}
						}
						if strings.Join(got, "\x00") != strings.Join(*a.Scopes, "\x00") {
							t.Errorf("scopes = %v, want %v", got, *a.Scopes)
						}
					}
					if a.HasExpiresAt != nil && (info.ExpiresAt != nil) != *a.HasExpiresAt {
						t.Errorf("hasExpiresAt = %v", info.ExpiresAt != nil)
					}
					if a.ExpiresAtEpoch != nil {
						if info.ExpiresAt == nil || info.ExpiresAt.Unix() != *a.ExpiresAtEpoch {
							t.Errorf("expiresAt = %v, want epoch %d", info.ExpiresAt, *a.ExpiresAtEpoch)
						}
					}
				case "authentication_error":
					if !errors.As(err, &authErr) {
						t.Errorf("want AuthenticationError, got %T %v", err, err)
					}
				case "api_error":
					if !errors.As(err, &apiErr) {
						t.Errorf("want APIError, got %T %v", err, err)
					}
				default:
					t.Fatalf("unknown outcome %q", want.Outcome)
				}
				if err != nil && strings.TrimSpace(token) != "" && strings.Contains(err.Error(), token) {
					t.Errorf("error message contains the token")
				}
			}

			switch {
			case len(vec.Steps) > 0:
				for _, step := range vec.Steps {
					clockMu.Lock()
					clock = clock.Add(time.Duration(step.AdvanceSeconds) * time.Second)
					clockMu.Unlock()
					token := step.Token
					if token == "" {
						token = vec.Token
					}
					check(token, step.Expect)
				}
			case vec.Concurrent > 0:
				var wg sync.WaitGroup
				for i := 0; i < vec.Concurrent; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						check(vec.Token, *vec.Expect)
					}()
				}
				wg.Wait()
			default:
				check(vec.Token, *vec.Expect)
			}

			wantHits := map[string]int{}
			if vec.ExpectAfter != nil {
				wantHits = vec.ExpectAfter.RequestsTo
			} else if vec.Expect != nil {
				wantHits = vec.Expect.RequestsTo
			}
			mu.Lock()
			defer mu.Unlock()
			for path, n := range wantHits {
				if hits[path] != n {
					t.Errorf("requests to %s = %d, want %d", path, hits[path], n)
				}
			}
		})
	}
}
