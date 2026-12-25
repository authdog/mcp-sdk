package authdogmcp

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout       = 10 * time.Second
	defaultClockSkew     = 60 * time.Second
	defaultRetryDelay    = 100 * time.Millisecond
	defaultJWKSCacheTTL  = 300 * time.Second
	defaultJWKSCooldown  = 30 * time.Second
	maxUserinfoCacheSize = 1000
	maxResponseBytes     = 8 << 20
)

// Mode selects how bearer tokens are verified.
type Mode string

const (
	// ModeAuto verifies JWT-shaped tokens locally when an Issuer is set, and
	// uses introspection or userinfo for everything else. It is the default.
	ModeAuto Mode = "auto"
	// ModeUserinfo always uses the userinfo endpoint.
	ModeUserinfo Mode = "userinfo"
	// ModeJWT only accepts locally verified JWTs; it requires an Issuer.
	ModeJWT Mode = "jwt"
)

// IntrospectionConfig enables RFC 7662 token introspection for opaque tokens.
type IntrospectionConfig struct {
	// Endpoint defaults to {Issuer}/introspect.
	Endpoint     string
	ClientID     string
	ClientSecret string
}

// Verifier verifies MCP bearer access tokens, locally (JWT/JWKS), by
// introspection, or against the Authdog userinfo endpoint, and resolves them
// into an AuthInfo identity. It is safe for concurrent use.
type Verifier struct {
	baseURL    string
	httpClient *http.Client
	cfg        VerifierConfig
	mode       Mode
	now        func() time.Time

	jwt   *jwtVerifier
	cache *userinfoCache
}

// VerifierConfig holds configuration for a Verifier. Zero values select the
// documented defaults.
type VerifierConfig struct {
	// BaseURL is the base URL of the Authdog API (e.g. https://api.authdog.com).
	BaseURL string
	// Timeout is the per-request timeout. Defaults to 10 seconds when zero.
	Timeout time.Duration

	// Mode defaults to ModeAuto.
	Mode Mode
	// Issuer is the expected "iss"; setting it enables local verification.
	Issuer string
	// Audience is the expected "aud"; not checked when empty.
	Audience string
	// JWKSURI skips OIDC discovery when set.
	JWKSURI string
	// Algorithms allowed for local verification. Defaults to RS256, ES256 and
	// EdDSA. "none" and HMAC algorithms are never accepted, even if listed.
	Algorithms []string
	// ClockSkew tolerance for "exp" and "nbf". Defaults to 60 seconds when
	// zero; a negative value means no tolerance.
	ClockSkew time.Duration
	// Now is an injectable clock, also used for caches and expiries.
	Now func() time.Time

	// MaxRetries is the number of retries for idempotent requests (timeout,
	// 502, 503, 504). Defaults to 0. A 401 or any other status is never retried.
	MaxRetries int
	// RetryBaseDelay doubles per attempt with jitter. Defaults to 100 ms.
	RetryBaseDelay time.Duration

	// JWKSCacheTTL is how long keys are used before a refresh. Defaults to 300
	// seconds. A failed refresh keeps the cached keys (for at most 24 hours).
	JWKSCacheTTL time.Duration
	// JWKSCooldown is the minimum gap between JWKS fetch attempts caused by a
	// stale cache or an unknown kid. Defaults to 30 seconds; negative means none.
	JWKSCooldown time.Duration

	// UserinfoCacheTTL caches successful userinfo results (keyed by a SHA-256
	// of the token, never past the token's own expiry, at most 1000 entries).
	// Zero disables the cache.
	UserinfoCacheTTL time.Duration

	// Introspection opts in to RFC 7662 introspection of opaque tokens.
	Introspection *IntrospectionConfig
}

// NewVerifier creates a new Verifier from the given configuration. It panics
// if the configuration is invalid (see New); use New to get an error instead.
func NewVerifier(cfg VerifierConfig) *Verifier {
	v, err := New(cfg)
	if err != nil {
		panic("authdogmcp: " + err.Error())
	}
	return v
}

// New creates a Verifier, returning an error for an invalid configuration: a
// blank BaseURL, ModeJWT without an Issuer, an unknown Mode, or an Algorithms list with no
// asymmetric algorithm.
func New(cfg VerifierConfig) (*Verifier, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("BaseURL is required")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeAuto
	}
	if mode != ModeAuto && mode != ModeUserinfo && mode != ModeJWT {
		return nil, fmt.Errorf("unknown mode %q", string(mode))
	}
	if mode == ModeJWT && cfg.Issuer == "" {
		return nil, errors.New("Issuer is required when Mode is jwt")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	v := &Verifier{
		baseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		httpClient: &http.Client{Timeout: timeout},
		cfg:        cfg,
		mode:       mode,
		now:        now,
	}
	if cfg.Issuer != "" && mode != ModeUserinfo {
		j, err := newJWTVerifier(v)
		if err != nil {
			return nil, err
		}
		v.jwt = j
	}
	if cfg.UserinfoCacheTTL > 0 {
		v.cache = newUserinfoCache()
	}
	return v, nil
}

// VerifyToken verifies an MCP bearer access token and returns the resolved
// *AuthInfo.
//
// Order: an empty token is rejected without a request; with an Issuer set and
// a mode other than userinfo, a JWT-shaped token (or any token in ModeJWT) is
// verified locally and a failure is final; then introspection (opaque tokens,
// when configured); then GET {BaseURL}/v1/userinfo.
//
// It returns *AuthenticationError when the token is rejected, and *APIError
// when verification could not be completed.
func (v *Verifier) VerifyToken(ctx context.Context, accessToken string) (*AuthInfo, error) {
	if strings.TrimSpace(accessToken) == "" {
		return nil, &AuthenticationError{Message: "Access token must not be empty"}
	}

	if v.jwt != nil && (v.mode == ModeJWT || looksLikeJWT(accessToken)) {
		// A JWT-shaped token that fails local verification is rejected; it is
		// never retried against userinfo.
		return v.jwt.verify(ctx, accessToken)
	}

	if v.cfg.Introspection != nil && v.mode != ModeUserinfo {
		return v.introspect(ctx, accessToken)
	}

	return v.verifyViaUserinfoCached(ctx, accessToken)
}

func (v *Verifier) verifyViaUserinfoCached(ctx context.Context, token string) (*AuthInfo, error) {
	if v.cache == nil {
		return v.verifyViaUserinfo(ctx, token)
	}
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	if info, ok := v.cache.get(key, v.now()); ok {
		return info, nil
	}
	info, err := v.verifyViaUserinfo(ctx, token)
	if err != nil {
		return nil, err
	}
	now := v.now()
	validUntil := now.Add(v.cfg.UserinfoCacheTTL)
	if info.ExpiresAt != nil && info.ExpiresAt.Before(validUntil) {
		validUntil = *info.ExpiresAt
	}
	if validUntil.After(now) {
		v.cache.put(key, info, validUntil)
	}
	return copyAuthInfo(info), nil
}

func (v *Verifier) verifyViaUserinfo(ctx context.Context, accessToken string) (*AuthInfo, error) {
	url := fmt.Sprintf("%s/v1/userinfo", v.baseURL)

	status, body, err := v.withRetry(ctx, func() (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, nil, &APIError{Message: fmt.Sprintf("failed to create request: %v", err)}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))
		return v.do(req)
	})
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			return nil, err
		}
		return nil, &APIError{Message: redactToken(fmt.Sprintf("request failed: %v", err), accessToken)}
	}

	switch {
	case status >= 200 && status < 300:
		var userInfo UserInfoResponse
		if err := json.Unmarshal(body, &userInfo); err != nil {
			return nil, &APIError{Message: redactToken(fmt.Sprintf("failed to unmarshal response: %v", err), accessToken)}
		}
		if userInfo.User.ID == "" {
			return nil, &APIError{Message: "Invalid response: missing user id in userinfo payload"}
		}
		return v.newAuthInfo(accessToken, &userInfo), nil
	case status == http.StatusUnauthorized:
		return nil, &AuthenticationError{Message: "Unauthorized - invalid or expired token"}
	default:
		return nil, &APIError{Message: redactToken(fmt.Sprintf("HTTP error %d: %s", status, string(body)), accessToken)}
	}
}

// redactToken keeps the bearer token out of messages built from upstream text,
// which may echo the request.
func redactToken(message, token string) string {
	return strings.ReplaceAll(message, token, "[redacted]")
}

// do sends one request and reads the (bounded) body.
func (v *Verifier) do(req *http.Request) (int, []byte, error) {
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// newAuthInfo maps a userinfo response into the verified AuthInfo identity.
func (v *Verifier) newAuthInfo(token string, resp *UserInfoResponse) *AuthInfo {
	info := &AuthInfo{
		Token:    token,
		Subject:  resp.User.ID,
		Username: resp.User.UserName,
		User:     resp.User,
	}

	for _, e := range resp.User.Emails {
		if e.Value != "" {
			info.Email = e.Value
			break
		}
	}

	if resp.Session.RemainingSeconds > 0 {
		expiresAt := v.now().Add(time.Duration(resp.Session.RemainingSeconds) * time.Second)
		info.ExpiresAt = &expiresAt
	}

	return info
}

func copyAuthInfo(in *AuthInfo) *AuthInfo {
	out := *in
	out.Scopes = append([]string(nil), in.Scopes...)
	if in.ExpiresAt != nil {
		t := *in.ExpiresAt
		out.ExpiresAt = &t
	}
	return &out
}

// userinfoCache is a bounded cache of successful userinfo results.
type userinfoCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front = oldest
}

type cacheEntry struct {
	key        string
	info       *AuthInfo
	validUntil time.Time
}

func newUserinfoCache() *userinfoCache {
	return &userinfoCache{entries: map[string]*list.Element{}, order: list.New()}
}

func (c *userinfoCache) get(key string, now time.Time) (*AuthInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if !now.Before(e.validUntil) {
		c.order.Remove(el)
		delete(c.entries, key)
		return nil, false
	}
	return copyAuthInfo(e.info), true
}

func (c *userinfoCache) put(key string, info *AuthInfo, validUntil time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.order.Remove(el)
		delete(c.entries, key)
	}
	for c.order.Len() >= maxUserinfoCacheSize {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cacheEntry).key)
	}
	c.entries[key] = c.order.PushBack(&cacheEntry{key: key, info: copyAuthInfo(info), validUntil: validUntil})
}
