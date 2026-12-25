package authdogmcp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var defaultAlgorithms = []string{"RS256", "ES256", "EdDSA"}

var jwtShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// looksLikeJWT reports whether the token has the three dot-separated segments
// of a compact JWS.
func looksLikeJWT(token string) bool {
	return jwtShape.MatchString(token)
}

func isAsymmetricAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
		return true
	}
	return false
}

func algFamily(alg string) string {
	switch {
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"):
		return "RSA"
	case strings.HasPrefix(alg, "ES"):
		return "EC"
	case alg == "EdDSA":
		return "OKP"
	}
	return ""
}

func ecCurveFor(alg string) string {
	switch alg {
	case "ES256":
		return "P-256"
	case "ES384":
		return "P-384"
	case "ES512":
		return "P-521"
	}
	return ""
}

func rejected() error { return &AuthenticationError{Message: "Invalid or expired token"} }

// jwtVerifier verifies access tokens locally: signature against the issuer's
// JWKS, then iss, aud, exp, nbf. Anything not positively verified is an error:
// a rejected token is an AuthenticationError, an unreachable or broken issuer
// is an APIError.
type jwtVerifier struct {
	v          *Verifier
	algorithms []string
	skew       time.Duration

	mu     sync.Mutex
	store  *jwksStore
	flight flight
}

func newJWTVerifier(v *Verifier) (*jwtVerifier, error) {
	algs := v.cfg.Algorithms
	if len(algs) == 0 {
		algs = defaultAlgorithms
	}
	// "none" and HMAC are never acceptable for tokens signed by an issuer:
	// only known asymmetric algorithms pass the allowlist.
	var allowed []string
	for _, a := range algs {
		if isAsymmetricAlg(a) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("Algorithms has no asymmetric algorithm")
	}
	skew := v.cfg.ClockSkew
	if skew == 0 {
		skew = defaultClockSkew
	} else if skew < 0 {
		skew = 0
	}
	return &jwtVerifier{v: v, algorithms: allowed, skew: skew}, nil
}

func (j *jwtVerifier) allows(alg string) bool {
	for _, a := range j.algorithms {
		if a == alg {
			return true
		}
	}
	return false
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

func parseHeader(token string) (jwtHeader, bool) {
	seg := token
	if i := strings.IndexByte(token, '.'); i >= 0 {
		seg = token[:i]
	}
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return jwtHeader{}, false
	}
	var h jwtHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return jwtHeader{}, false
	}
	return h, true
}

func (j *jwtVerifier) verify(ctx context.Context, token string) (*AuthInfo, error) {
	// Reject what can be rejected without touching the network: opaque tokens,
	// unreadable headers and disallowed algorithms (none, HMAC, ...).
	if !looksLikeJWT(token) {
		return nil, rejected()
	}
	hdr, ok := parseHeader(token)
	if !ok || !j.allows(hdr.Alg) {
		return nil, rejected()
	}

	store, err := j.getStore(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := store.keysFor(ctx, hdr.Kid, hdr.Kid != "")
	if err != nil {
		return nil, err
	}

	candidates := selectKeys(keys, hdr)
	if len(candidates) == 0 {
		return nil, rejected()
	}
	var verification jwt.VerificationKeySet
	for _, c := range candidates {
		verification.Keys = append(verification.Keys, c)
	}

	opts := []jwt.ParserOption{
		jwt.WithValidMethods(j.algorithms),
		jwt.WithIssuer(j.v.cfg.Issuer),
		jwt.WithLeeway(j.skew),
		jwt.WithTimeFunc(j.v.now),
		jwt.WithExpirationRequired(),
	}
	if j.v.cfg.Audience != "" {
		opts = append(opts, jwt.WithAudience(j.v.cfg.Audience))
	}
	claims := jwt.MapClaims{}
	parsed, err := jwt.NewParser(opts...).ParseWithClaims(token, claims, func(*jwt.Token) (interface{}, error) {
		return verification, nil
	})
	if err != nil || !parsed.Valid {
		// Key fetching happened above, so a failure here is the token.
		return nil, rejected()
	}
	return jwtAuthInfo(token, claims)
}

// selectKeys picks the keys that may verify a token with this header: matching
// kid when present, a compatible key type, and a compatible alg/use.
func selectKeys(keys []jwk, hdr jwtHeader) []jwt.VerificationKey {
	var out []jwt.VerificationKey
	family := algFamily(hdr.Alg)
	for _, k := range keys {
		if hdr.Kid != "" && k.kid != hdr.Kid {
			continue
		}
		if k.kty != family || (k.alg != "" && k.alg != hdr.Alg) || (k.use != "" && k.use != "sig") {
			continue
		}
		if family == "EC" && k.crv != ecCurveFor(hdr.Alg) {
			continue
		}
		switch k.key.(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
			out = append(out, crypto.PublicKey(k.key))
		}
	}
	return out
}

func (j *jwtVerifier) getStore(ctx context.Context) (*jwksStore, error) {
	j.mu.Lock()
	store := j.store
	j.mu.Unlock()
	if store != nil {
		return store, nil
	}
	// Discovery failure is not remembered: the next call retries it.
	err := j.flight.do(ctx, func(fctx context.Context) error {
		j.mu.Lock()
		done := j.store != nil
		j.mu.Unlock()
		if done {
			return nil // a concurrent caller finished discovery first
		}
		uri := j.v.cfg.JWKSURI
		if uri == "" {
			var err error
			if uri, err = j.discover(fctx); err != nil {
				return &APIError{Message: "OIDC discovery failed for the configured issuer"}
			}
		}
		s := j.v.newJWKSStore(uri)
		j.mu.Lock()
		j.store = s
		j.mu.Unlock()
		return nil
	})
	if err != nil {
		return nil, wrapCtxErr(err)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.store, nil
}

func wrapCtxErr(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return err
	}
	return &APIError{Message: fmt.Sprintf("request failed: %v", err)}
}

func (j *jwtVerifier) discover(ctx context.Context) (string, error) {
	issuer := strings.TrimRight(j.v.cfg.Issuer, "/")
	status, body, err := j.v.withRetry(ctx, func() (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		return j.v.do(req)
	})
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", errors.New("discovery status")
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", errors.New("invalid discovery document")
	}
	// The discovery document must report the same issuer (RFC 8414 / OIDC
	// Discovery); a missing or different value is rejected.
	if strings.TrimRight(doc.Issuer, "/") != issuer {
		return "", errors.New("issuer mismatch")
	}
	if doc.JWKSURI == "" {
		return issuer + "/.well-known/jwks.json", nil
	}
	return doc.JWKSURI, nil
}

func jwtAuthInfo(token string, claims map[string]any) (*AuthInfo, error) {
	sub, _ := claims["sub"].(string)
	exp, expOK := claims["exp"].(float64)
	if sub == "" || !expOK {
		return nil, rejected()
	}
	username := nonEmptyString(claims["preferred_username"])
	if username == "" {
		username = nonEmptyString(claims["username"])
	}
	if username == "" {
		username = sub
	}
	expiresAt := epochToTime(exp)
	return &AuthInfo{
		Token:     token,
		Subject:   sub,
		Username:  username,
		Email:     nonEmptyString(claims["email"]),
		Scopes:    scopesFromClaims(claims),
		ExpiresAt: &expiresAt,
		Claims:    claims,
	}, nil
}

func epochToTime(sec float64) time.Time {
	whole, frac := math.Modf(sec)
	return time.Unix(int64(whole), int64(frac*1e9))
}

func nonEmptyString(v any) string {
	s, _ := v.(string)
	return s
}

// scopesFromClaims reads scopes from "scope" (space separated string or array)
// or "scp".
func scopesFromClaims(claims map[string]any) []string {
	raw, ok := claims["scope"]
	if !ok || raw == nil {
		raw = claims["scp"]
	}
	scopes := []string{}
	switch r := raw.(type) {
	case string:
		scopes = append(scopes, strings.Fields(r)...)
	case []any:
		for _, s := range r {
			if str, ok := s.(string); ok && str != "" {
				scopes = append(scopes, str)
			}
		}
	}
	return scopes
}
