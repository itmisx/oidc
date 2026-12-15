package rp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/itmisx/oidc"
)

// Exchange 在回调校验 state 后，用授权码和原始 PKCE verifier 换取令牌。
// 返回的 ID Token 仍需验签并校验声明，尤其是本次登录的 nonce。
func (c *Client) Exchange(ctx context.Context, code, verifier string) (*oidc.TokenResponse, error) {
	if c == nil || c.config.ClientID == "" {
		return nil, oidc.ErrInvalidClient
	}
	if err := validateRedirectURI(c.config.RedirectURI); err != nil {
		return nil, err
	}
	if code == "" || (c.config.ClientSecret == "" && verifier == "") {
		return nil, fmt.Errorf("%w: missing code or PKCE verifier", oidc.ErrInvalidRequest)
	}
	// 回调地址必须与授权请求完全一致。state 和 nonce 不参与换码请求。
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {c.config.RedirectURI},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	if c.config.ClientSecret == "" {
		form.Set("client_id", c.config.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.metadata.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.config.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(c.config.ClientID), url.QueryEscape(c.config.ClientSecret))
	}

	// 换码是后端直连请求，禁止通过重定向把授权码和凭证转发到其他地址。
	resp, err := c.doBackendRequest(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: exchange code: %w", err)
	}
	defer resp.Body.Close()
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSize {
		return nil, oidc.ErrInvalidToken
	}
	var result struct {
		oidc.TokenResponse
		Error oidc.ErrorCode `json:"error"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("oidc: invalid token response (HTTP %d): %w", resp.StatusCode, err)
	}
	// 保留 OP 返回的具体错误码，包括 SDK 尚未定义的扩展错误。
	if result.Error != "" {
		return nil, fmt.Errorf("oidc: token exchange failed (HTTP %d): %w", resp.StatusCode, result.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: token exchange failed (HTTP %d)", resp.StatusCode)
	}
	if result.AccessToken == "" || !strings.EqualFold(result.TokenType, "Bearer") || result.ExpiresIn < 0 {
		return nil, oidc.ErrInvalidToken
	}
	if result.IDToken == "" {
		return nil, oidc.ErrInvalidIDToken
	}
	return &result.TokenResponse, nil
}
