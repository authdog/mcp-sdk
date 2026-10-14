package authdogmcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// introspect performs RFC 7662 token introspection for an opaque token.
//
// active other than true, a wrong issuer or audience, or a missing subject is
// a rejected token (AuthenticationError). Everything else that goes wrong,
// including the platform refusing our own client credentials, is an APIError:
// the token was not judged. Introspection is not retried.
func (v *Verifier) introspect(ctx context.Context, token string) (*AuthInfo, error) {
	settings := v.cfg.Introspection
	endpoint := settings.Endpoint
	if endpoint == "" && v.cfg.Issuer != "" {
		endpoint = strings.TrimRight(v.cfg.Issuer, "/") + "/introspect"
	}
	if endpoint == "" {
		return nil, &APIError{Message: "Introspection needs an endpoint or an issuer"}
	}

	failed := &APIError{Message: "Token introspection failed: the introspection endpoint did not return a usable response"}

	form := "token=" + url.QueryEscape(token) + "&token_type_hint=access_token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form))
	if err != nil {
		return nil, failed
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.SetBasicAuth(settings.ClientID, settings.ClientSecret)

	status, body, err := v.do(req)
	if err != nil || status < 200 || status >= 300 {
		return nil, failed
	}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil || data == nil {
		return nil, failed
	}

	if active, _ := data["active"].(bool); !active {
		return nil, rejected()
	}
	if v.cfg.Issuer != "" {
		if iss, present := data["iss"]; present && iss != v.cfg.Issuer {
			return nil, rejected()
		}
	}
	if v.cfg.Audience != "" && !audienceContains(data["aud"], v.cfg.Audience) {
		return nil, rejected()
	}
	sub, _ := data["sub"].(string)
	if sub == "" {
		return nil, rejected()
	}

	username := nonEmptyString(data["username"])
	if username == "" {
		username = nonEmptyString(data["preferred_username"])
	}
	if username == "" {
		username = sub
	}
	info := &AuthInfo{
		Token:    token,
		Subject:  sub,
		Username: username,
		Email:    nonEmptyString(data["email"]),
		Scopes:   scopesFromClaims(data),
		Claims:   data,
	}
	if exp, ok := data["exp"].(float64); ok {
		t := epochToTime(exp)
		info.ExpiresAt = &t
	}
	return info, nil
}

func audienceContains(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}
