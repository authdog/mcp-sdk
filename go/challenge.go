package authdogmcp

import (
	"errors"
	"fmt"
	"strings"
)

// ChallengeKind selects the kind of WWW-Authenticate challenge to build.
type ChallengeKind string

const (
	// ChallengeMissingToken is a request without credentials (401).
	ChallengeMissingToken ChallengeKind = "missing_token"
	// ChallengeInvalidToken is a rejected token (401).
	ChallengeInvalidToken ChallengeKind = "invalid_token"
	// ChallengeInsufficientScope is a valid token lacking scopes (403).
	ChallengeInsufficientScope ChallengeKind = "insufficient_scope"
)

// Challenge is an HTTP status and, when applicable, the WWW-Authenticate value.
type Challenge struct {
	Status int
	// Header is the WWW-Authenticate value; empty when no challenge applies
	// (a 503 for an upstream failure).
	Header string
}

func quoteParam(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

// BuildChallenge builds the RFC 6750 / RFC 9728 WWW-Authenticate challenge:
// 401 when credentials are missing or rejected, 403 when the token lacks
// scopes. scopes is only used for ChallengeInsufficientScope. An empty
// resourceMetadataURL is omitted. An unknown kind is an error.
func BuildChallenge(kind ChallengeKind, scopes []string, resourceMetadataURL string) (Challenge, error) {
	var params []string
	var status int
	switch kind {
	case ChallengeMissingToken:
		status = 401
	case ChallengeInvalidToken:
		status = 401
		params = append(params, "error="+quoteParam("invalid_token"))
	case ChallengeInsufficientScope:
		status = 403
		params = append(params, "error="+quoteParam("insufficient_scope"))
		if len(scopes) > 0 {
			params = append(params, "scope="+quoteParam(strings.Join(scopes, " ")))
		}
	default:
		return Challenge{}, fmt.Errorf("unknown challenge kind: %q", string(kind))
	}
	if resourceMetadataURL != "" {
		params = append(params, "resource_metadata="+quoteParam(resourceMetadataURL))
	}
	header := "Bearer"
	if len(params) > 0 {
		header += " " + strings.Join(params, ", ")
	}
	return Challenge{Status: status, Header: header}, nil
}

// ChallengeForError maps a verification error to an HTTP response: an
// authentication error is a 401 invalid_token, an insufficient scope error a
// 403 naming the required scopes, and an API error (the token could not be
// checked) a 503 with no Bearer challenge. ok is false for errors this SDK
// does not own.
func ChallengeForError(err error, resourceMetadataURL string) (c Challenge, ok bool) {
	var scopeErr *InsufficientScopeError
	var authErr *AuthenticationError
	var apiErr *APIError
	switch {
	case errors.As(err, &scopeErr):
		c, _ = BuildChallenge(ChallengeInsufficientScope, scopeErr.RequiredScopes, resourceMetadataURL)
		return c, true
	case errors.As(err, &authErr):
		c, _ = BuildChallenge(ChallengeInvalidToken, nil, resourceMetadataURL)
		return c, true
	case errors.As(err, &apiErr):
		return Challenge{Status: 503}, true
	}
	return Challenge{}, false
}
