// Package mcpadapter adapts an authdogmcp.Verifier to the official MCP Go SDK
// (github.com/modelcontextprotocol/go-sdk) auth hook, auth.RequireBearerToken.
//
// It lives in its own module so the core verifier module keeps its go 1.21
// requirement and its small dependency graph; the official SDK needs go 1.25.
package mcpadapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	authdogmcp "github.com/authdog/mcp-sdk/go"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

// ErrVerificationUnavailable is returned (wrapped) when the verification could
// not be completed (Authdog API or network failure). It deliberately does not
// unwrap to auth.ErrInvalidToken, so the SDK answers 500, never 401.
var ErrVerificationUnavailable = errors.New("token verification is temporarily unavailable")

// ErrInsufficientScope is returned (wrapped) when the verifier itself reports
// an *authdogmcp.InsufficientScopeError. The official SDK has no error type
// for it; enforce scopes with Options.Scopes instead, which the SDK answers
// with 403.
var ErrInsufficientScope = errors.New("insufficient scope")

// VerifierSource is the part of *authdogmcp.Verifier the adapter needs.
type VerifierSource interface {
	VerifyToken(ctx context.Context, accessToken string) (*authdogmcp.AuthInfo, error)
}

// Options configure the adapter.
type Options struct {
	// Resource is the RFC 8707 identifier of this MCP server. It is reported
	// as TokenInfo.Extra["resource"]. The official SDK has no expected-resource
	// check; the Authdog verifier already checks "aud" when Audience is set.
	Resource string
	// ResourceMetadataURL is returned as resource_metadata in the
	// WWW-Authenticate header on 401/403 (used by RequireBearerToken).
	ResourceMetadataURL string
	// Scopes are the required scopes, enforced by the SDK middleware (403).
	Scopes []string
	// AllowMissingExpiration lets tokens without an expiry through (userinfo
	// results may have none). The SDK rejects them with 401 by default.
	AllowMissingExpiration bool
}

// NewTokenVerifier returns an auth.TokenVerifier backed by v.
//
// Error translation (the SDK middleware maps the error to HTTP):
//   - authentication error (rejected token): wraps auth.ErrInvalidToken, 401
//   - API error / any other error: wraps ErrVerificationUnavailable, 500
//     (the SDK has no 503)
//   - insufficient scope reported by the verifier: wraps ErrInsufficientScope,
//     500 (use Options.Scopes for a proper 403)
//
// Error messages never contain the token.
func NewTokenVerifier(v VerifierSource, opts Options) auth.TokenVerifier {
	return func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		info, err := v.VerifyToken(ctx, token)
		if err != nil {
			switch {
			case authdogmcp.IsInsufficientScopeError(err):
				return nil, fmt.Errorf("%w", ErrInsufficientScope)
			case authdogmcp.IsAuthenticationError(err):
				return nil, fmt.Errorf("%w: rejected by Authdog", auth.ErrInvalidToken)
			default:
				return nil, fmt.Errorf("%w", ErrVerificationUnavailable)
			}
		}
		if info == nil {
			return nil, fmt.Errorf("%w", ErrVerificationUnavailable)
		}
		return toTokenInfo(info, opts), nil
	}
}

func toTokenInfo(info *authdogmcp.AuthInfo, opts Options) *auth.TokenInfo {
	clientID := info.Subject
	if s, ok := info.Claims["client_id"].(string); ok && s != "" {
		clientID = s
	} else if s, ok := info.Claims["azp"].(string); ok && s != "" {
		clientID = s
	}
	var exp time.Time
	if info.ExpiresAt != nil {
		exp = *info.ExpiresAt
	}
	extra := map[string]any{
		"token":     info.Token,
		"subject":   info.Subject,
		"client_id": clientID,
		"username":  info.Username,
		"email":     info.Email,
	}
	if opts.Resource != "" {
		extra["resource"] = opts.Resource
	}
	return &auth.TokenInfo{
		Scopes:     append([]string(nil), info.Scopes...),
		Expiration: exp,
		UserID:     info.Subject,
		Extra:      extra,
	}
}

// RequireBearerToken returns the SDK's auth.RequireBearerToken middleware
// wired to v, with Options.ResourceMetadataURL, Scopes and
// AllowMissingExpiration passed through.
func RequireBearerToken(v VerifierSource, opts Options) func(http.Handler) http.Handler {
	return auth.RequireBearerToken(NewTokenVerifier(v, opts), &auth.RequireBearerTokenOptions{
		ResourceMetadataURL:    opts.ResourceMetadataURL,
		Scopes:                 opts.Scopes,
		AllowMissingExpiration: opts.AllowMissingExpiration,
	})
}
