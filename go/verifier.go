package authdogmcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// userAgent is sent on every request to the Authdog userinfo endpoint.
const userAgent = "authdog-mcp-go-sdk/0.1.0"

// Verifier verifies MCP bearer access tokens against the Authdog userinfo
// endpoint and resolves them into an AuthInfo identity.
type Verifier struct {
	baseURL    string
	httpClient *http.Client
}

// VerifierConfig holds configuration for a Verifier.
type VerifierConfig struct {
	// BaseURL is the base URL of the Authdog API (e.g. https://api.authdog.com).
	BaseURL string
	// Timeout is the per-request timeout. Defaults to 10 seconds when zero.
	Timeout time.Duration
}

// NewVerifier creates a new Verifier from the given configuration.
func NewVerifier(cfg VerifierConfig) *Verifier {
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	return &Verifier{
		baseURL: cfg.BaseURL,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// VerifyToken verifies an MCP bearer access token by calling
// GET {BaseURL}/v1/userinfo with an Authorization: Bearer header. On success it
// returns the resolved *AuthInfo identity.
//
// It returns *AuthenticationError when the token is rejected (HTTP 401), and
// *APIError for any other non-2xx response or transport-level failure.
func (v *Verifier) VerifyToken(ctx context.Context, accessToken string) (*AuthInfo, error) {
	url := fmt.Sprintf("%s/v1/userinfo", v.baseURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &APIError{Message: fmt.Sprintf("failed to create request: %v", err)}
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, &APIError{Message: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &APIError{Message: fmt.Sprintf("failed to read response body: %v", err)}
	}

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		var userInfo UserInfoResponse
		if err := json.Unmarshal(body, &userInfo); err != nil {
			return nil, &APIError{Message: fmt.Sprintf("failed to unmarshal response: %v", err)}
		}
		return newAuthInfo(accessToken, &userInfo), nil
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, &AuthenticationError{Message: "Unauthorized - invalid or expired token"}
	default:
		return nil, &APIError{Message: fmt.Sprintf("HTTP error %d: %s", resp.StatusCode, string(body))}
	}
}

// newAuthInfo maps a userinfo response into the verified AuthInfo identity.
func newAuthInfo(token string, resp *UserInfoResponse) *AuthInfo {
	info := &AuthInfo{
		Token:    token,
		Subject:  resp.User.ID,
		Username: resp.User.UserName,
		User:     resp.User,
	}

	if len(resp.User.Emails) > 0 {
		info.Email = resp.User.Emails[0].Value
	}

	if resp.Session.RemainingSeconds > 0 {
		expiresAt := time.Now().Add(time.Duration(resp.Session.RemainingSeconds) * time.Second)
		info.ExpiresAt = &expiresAt
	}

	return info
}
