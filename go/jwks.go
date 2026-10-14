package authdogmcp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const maxStaleJWKS = 24 * time.Hour

const errJWKSUnavailable = "Token verification failed: could not reach the JWKS endpoint or it returned an invalid response"

// jwk is a parsed public signing key.
type jwk struct {
	kid string
	alg string
	use string
	kty string
	crv string
	key crypto.PublicKey
}

// jwksStore keeps the issuer's signing keys.
//
//   - Concurrent callers share one in-flight fetch (no stampede).
//   - Keys are refreshed after the cache TTL; if the refresh fails the cached
//     keys keep being used (for at most a day).
//   - A token naming an unknown kid triggers at most one refresh per cooldown.
//   - With no cached keys, a failed fetch is an APIError (fail closed).
type jwksStore struct {
	fetch    func(ctx context.Context) (int, []byte, error)
	now      func() time.Time
	ttl      time.Duration
	cooldown time.Duration

	mu          sync.Mutex
	keys        []jwk
	loaded      bool
	gen         int // incremented on every successful load
	fetchedAt   time.Time
	lastAttempt time.Time
	attempted   bool

	flight flight
}

func (s *jwksStore) keysFor(ctx context.Context, kid string, hasKid bool) ([]jwk, error) {
	now := s.now()
	s.mu.Lock()
	loaded := s.loaded
	gen := s.gen
	s.mu.Unlock()
	if !loaded {
		if err := s.refresh(ctx, gen); err != nil {
			return nil, err
		}
		return s.snapshot(), nil
	}

	s.mu.Lock()
	stale := now.Sub(s.fetchedAt) >= s.ttl
	unknown := false
	if hasKid {
		unknown = true
		for _, k := range s.keys {
			if k.kid == kid {
				unknown = false
				break
			}
		}
	}
	cooled := !s.attempted || now.Sub(s.lastAttempt) >= s.cooldown
	fetchedAt := s.fetchedAt
	gen = s.gen
	s.mu.Unlock()

	if (stale || unknown) && cooled {
		if err := s.refresh(ctx, gen); err != nil {
			if ctx.Err() != nil || now.Sub(fetchedAt) > maxStaleJWKS {
				return nil, err
			}
			// Otherwise keep serving the cached keys.
		}
	}
	return s.snapshot(), nil
}

func (s *jwksStore) snapshot() []jwk {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys
}

// refresh fetches the keys once for all concurrent callers. seenGen is the key
// generation the caller observed; if another caller already refreshed since
// then, the fetch is skipped (this closes the window between a completed
// flight and a late caller that decided to refresh on stale information).
func (s *jwksStore) refresh(ctx context.Context, seenGen int) error {
	return wrapCtxErr(s.flight.do(ctx, func(fctx context.Context) error {
		s.mu.Lock()
		if s.gen != seenGen {
			s.mu.Unlock()
			return nil
		}
		s.lastAttempt = s.now()
		s.attempted = true
		s.mu.Unlock()
		keys, err := s.load(fctx)
		if err != nil {
			return &APIError{Message: errJWKSUnavailable}
		}
		s.mu.Lock()
		s.keys = keys
		s.loaded = true
		s.gen++
		s.fetchedAt = s.now()
		s.mu.Unlock()
		return nil
	}))
}

func (s *jwksStore) load(ctx context.Context) ([]jwk, error) {
	status, body, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, errors.New("jwks status")
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Keys == nil {
		return nil, errors.New("invalid JWKS")
	}
	keys := make([]jwk, 0, len(doc.Keys))
	for _, raw := range doc.Keys {
		if k, ok := parseJWK(raw); ok {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (v *Verifier) newJWKSStore(jwksURI string) *jwksStore {
	ttl := v.cfg.JWKSCacheTTL
	if ttl == 0 {
		ttl = defaultJWKSCacheTTL
	}
	cooldown := v.cfg.JWKSCooldown
	if cooldown == 0 {
		cooldown = defaultJWKSCooldown
	} else if cooldown < 0 {
		cooldown = 0
	}
	return &jwksStore{
		now:      v.now,
		ttl:      ttl,
		cooldown: cooldown,
		fetch: func(ctx context.Context) (int, []byte, error) {
			return v.withRetry(ctx, func() (int, []byte, error) {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
				if err != nil {
					return 0, nil, err
				}
				req.Header.Set("Accept", "application/json")
				req.Header.Set("User-Agent", userAgent)
				return v.do(req)
			})
		},
	}
}

func b64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

// parseJWK parses an RSA, EC (P-256/384/521) or OKP (Ed25519) public key.
// Anything else, or a malformed key, is skipped.
func parseJWK(raw json.RawMessage) (jwk, bool) {
	var j struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &j); err != nil {
		return jwk{}, false
	}
	k := jwk{kid: j.Kid, alg: j.Alg, use: j.Use, kty: j.Kty, crv: j.Crv}
	switch j.Kty {
	case "RSA":
		n, ok1 := b64(j.N)
		e, ok2 := b64(j.E)
		if !ok1 || !ok2 || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return jwk{}, false
		}
		exp := new(big.Int).SetBytes(e)
		if !exp.IsInt64() || exp.Int64() < 3 {
			return jwk{}, false
		}
		k.key = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return jwk{}, false
		}
		x, ok1 := b64(j.X)
		y, ok2 := b64(j.Y)
		if !ok1 || !ok2 {
			return jwk{}, false
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) > size || len(y) > size {
			return jwk{}, false
		}
		point := make([]byte, 1+2*size)
		point[0] = 4
		copy(point[1+size-len(x):], x)
		copy(point[1+2*size-len(y):], y)
		px, py := elliptic.Unmarshal(curve, point) //nolint:staticcheck // validates the point is on the curve
		if px == nil {
			return jwk{}, false
		}
		k.key = &ecdsa.PublicKey{Curve: curve, X: px, Y: py}
	case "OKP":
		if j.Crv != "Ed25519" {
			return jwk{}, false
		}
		x, ok := b64(j.X)
		if !ok || len(x) != ed25519.PublicKeySize {
			return jwk{}, false
		}
		k.key = ed25519.PublicKey(x)
	default:
		return jwk{}, false
	}
	return k, true
}
