package mcpadapter_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authdogmcp "github.com/authdog/mcp-sdk/go"
	"github.com/authdog/mcp-sdk/go/mcpadapter"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	goodToken = "good-token-SECRET-123"
	badToken  = "bad-token-SECRET-456"
	boomToken = "boom-token-SECRET-789"
	metaURL   = "https://mcp.example.com/.well-known/oauth-protected-resource"
)

// authdogAPI is a fake Authdog userinfo endpoint.
func authdogAPI(t *testing.T) *authdogmcp.Verifier {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") {
		case goodToken:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"session":{"remainingSeconds":3600},"user":{"id":"usr_1","userName":"ada","emails":[{"value":"ada@example.com"}]}}`)
		case badToken:
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return authdogmcp.NewVerifier(authdogmcp.VerifierConfig{BaseURL: srv.URL})
}

type stub struct {
	info *authdogmcp.AuthInfo
	err  error
}

func (s stub) VerifyToken(context.Context, string) (*authdogmcp.AuthInfo, error) {
	return s.info, s.err
}

func do(t *testing.T, h http.Handler, header string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func ok(captured **auth.TokenInfo) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if captured != nil {
			*captured = auth.TokenInfoFromContext(r.Context())
		}
		w.WriteHeader(http.StatusOK)
	})
}

func noLeak(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, tok := range []string{goodToken, badToken, boomToken} {
		if strings.Contains(rec.Body.String(), tok) || strings.Contains(rec.Header().Get("WWW-Authenticate"), tok) {
			t.Fatalf("token leaked in response: %q", rec.Body.String())
		}
	}
}

func TestAuthenticated(t *testing.T) {
	var got *auth.TokenInfo
	h := mcpadapter.RequireBearerToken(authdogAPI(t), mcpadapter.Options{
		ResourceMetadataURL: metaURL, Resource: "https://mcp.example.com/mcp",
	})(ok(&got))
	rec := do(t, h, "Bearer "+goodToken)
	if rec.Code != 200 || got == nil {
		t.Fatalf("code=%d info=%v", rec.Code, got)
	}
	if got.UserID != "usr_1" || got.Extra["username"] != "ada" || got.Extra["email"] != "ada@example.com" ||
		got.Extra["client_id"] != "usr_1" || got.Extra["resource"] != "https://mcp.example.com/mcp" ||
		got.Extra["token"] != goodToken {
		t.Fatalf("bad info: %+v", got)
	}
	if d := time.Until(got.Expiration); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("expiration off: %v", d)
	}
}

func TestRejectedToken401(t *testing.T) {
	h := mcpadapter.RequireBearerToken(authdogAPI(t), mcpadapter.Options{ResourceMetadataURL: metaURL})(ok(nil))
	rec := do(t, h, "Bearer "+badToken)
	if rec.Code != 401 {
		t.Fatalf("code=%d", rec.Code)
	}
	if c := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(c, "Bearer ") || !strings.Contains(c, `resource_metadata="`+metaURL+`"`) {
		t.Fatalf("challenge=%q", c)
	}
	noLeak(t, rec)
}

func TestMissingAndMalformedHeader401(t *testing.T) {
	h := mcpadapter.RequireBearerToken(authdogAPI(t), mcpadapter.Options{ResourceMetadataURL: metaURL})(ok(nil))
	for _, hdr := range []string{"", "Basic abc", "Bearer", "Bearer a b"} {
		rec := do(t, h, hdr)
		if rec.Code != 401 {
			t.Fatalf("%q: code=%d", hdr, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "resource_metadata") {
			t.Fatalf("%q: no challenge", hdr)
		}
	}
}

func TestInsufficientScope403(t *testing.T) {
	src := stub{info: &authdogmcp.AuthInfo{Token: goodToken, Subject: "u", Scopes: []string{"read"}}}
	exp := time.Now().Add(time.Hour)
	src.info.ExpiresAt = &exp
	h := mcpadapter.RequireBearerToken(src, mcpadapter.Options{Scopes: []string{"read", "write"}, ResourceMetadataURL: metaURL})(ok(nil))
	rec := do(t, h, "Bearer "+goodToken)
	if rec.Code != 403 {
		t.Fatalf("code=%d", rec.Code)
	}
	if c := rec.Header().Get("WWW-Authenticate"); !strings.Contains(c, `scope="read write"`) {
		t.Fatalf("challenge=%q", c)
	}
	// Sufficient scopes pass.
	h = mcpadapter.RequireBearerToken(src, mcpadapter.Options{Scopes: []string{"read"}})(ok(nil))
	if rec := do(t, h, "Bearer "+goodToken); rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
}

func TestAPIErrorIsServerError(t *testing.T) {
	h := mcpadapter.RequireBearerToken(authdogAPI(t), mcpadapter.Options{})(ok(nil))
	rec := do(t, h, "Bearer "+boomToken)
	if rec.Code != 500 || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("code=%d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	noLeak(t, rec)
}

func TestVerifierReportedInsufficientScopeIsNot401(t *testing.T) {
	src := stub{err: &authdogmcp.InsufficientScopeError{Message: "Insufficient scope: missing write", MissingScopes: []string{"write"}}}
	rec := do(t, mcpadapter.RequireBearerToken(src, mcpadapter.Options{})(ok(nil)), "Bearer "+goodToken)
	if rec.Code != 500 {
		t.Fatalf("code=%d", rec.Code)
	}
}

func TestErrorTranslation(t *testing.T) {
	v := mcpadapter.NewTokenVerifier(stub{err: &authdogmcp.AuthenticationError{Message: "x " + badToken}}, mcpadapter.Options{})
	_, err := v(context.Background(), badToken, nil)
	if !errors.Is(err, auth.ErrInvalidToken) || strings.Contains(err.Error(), badToken) {
		t.Fatalf("err=%v", err)
	}
	v = mcpadapter.NewTokenVerifier(stub{err: &authdogmcp.APIError{Message: "x " + boomToken}}, mcpadapter.Options{})
	_, err = v(context.Background(), boomToken, nil)
	if errors.Is(err, auth.ErrInvalidToken) || !errors.Is(err, mcpadapter.ErrVerificationUnavailable) || strings.Contains(err.Error(), boomToken) {
		t.Fatalf("err=%v", err)
	}
	v = mcpadapter.NewTokenVerifier(stub{err: errors.New("boom")}, mcpadapter.Options{})
	if _, err = v(context.Background(), "t", nil); errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("generic error must not be invalid token: %v", err)
	}
}

func TestClientIDFromClaims(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		claims map[string]any
		want   string
	}{
		"client_id": {map[string]any{"client_id": "c1", "azp": "a1"}, "c1"},
		"azp":       {map[string]any{"azp": "a1"}, "a1"},
		"subject":   {nil, "sub"},
	} {
		v := mcpadapter.NewTokenVerifier(stub{info: &authdogmcp.AuthInfo{Subject: "sub", Claims: tc.claims, ExpiresAt: &exp}}, mcpadapter.Options{})
		ti, err := v(context.Background(), "t", nil)
		if err != nil || ti.Extra["client_id"] != tc.want {
			t.Fatalf("%s: %v %v", name, ti, err)
		}
	}
}

func TestMissingExpiration(t *testing.T) {
	src := stub{info: &authdogmcp.AuthInfo{Subject: "u"}}
	if rec := do(t, mcpadapter.RequireBearerToken(src, mcpadapter.Options{})(ok(nil)), "Bearer t"); rec.Code != 401 {
		t.Fatalf("code=%d", rec.Code)
	}
	if rec := do(t, mcpadapter.RequireBearerToken(src, mcpadapter.Options{AllowMissingExpiration: true})(ok(nil)), "Bearer t"); rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
}

// Real MCP streamable-HTTP tool call through the official server and client.
type bearerRT struct{ token string }

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	return http.DefaultTransport.RoundTrip(r)
}

type whoamiIn struct{}
type whoamiOut struct {
	User string `json:"user"`
}

func TestRealMCPToolCall(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "whoami"}, func(_ context.Context, req *mcp.CallToolRequest, _ whoamiIn) (*mcp.CallToolResult, whoamiOut, error) {
		return nil, whoamiOut{User: req.Extra.TokenInfo.UserID}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	srv := httptest.NewServer(mcpadapter.RequireBearerToken(authdogAPI(t), mcpadapter.Options{ResourceMetadataURL: metaURL})(handler))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil)

	// Authenticated.
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL, HTTPClient: &http.Client{Transport: bearerRT{goodToken}}, MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	if sc, _ := res.StructuredContent.(map[string]any); sc["user"] != "usr_1" {
		t.Fatalf("structured=%v", res.StructuredContent)
	}

	// Unauthenticated and rejected.
	for _, tok := range []string{"", badToken} {
		_, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: srv.URL, HTTPClient: &http.Client{Transport: bearerRT{tok}}, MaxRetries: -1,
		}, nil)
		if err == nil {
			t.Fatalf("token %q: expected connect failure", tok)
		}
		if strings.Contains(err.Error(), badToken) {
			t.Fatal("token leaked in client error")
		}
	}
}
