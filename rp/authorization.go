package rp

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/itmisx/oidc"
)

// AuthorizationRequest 描述一次 Authorization Code Flow 的授权请求。
// State 和 Nonce 应由业务系统生成并保存，回调时分别用于防 CSRF 和绑定 ID Token。
type AuthorizationRequest struct {
	State  string
	Nonce  string
	Scopes []string

	// CodeChallenge 和 CodeChallengeMethod 用于 PKCE。
	// 公共客户端应使用 S256，并把对应的 verifier 保存到回调阶段。
	CodeChallenge       string
	CodeChallengeMethod string
}

// AuthorizationURL 根据 Discovery 文档构造 OP 授权端点的完整跳转地址。
// 该方法只生成 URL，不发起 HTTP 请求，也不保存 state、nonce 或 PKCE verifier。
func (c *Client) AuthorizationURL(request AuthorizationRequest) (string, error) {
	if c == nil {
		return "", fmt.Errorf("%w: nil client", oidc.ErrInvalidClient)
	}
	if c.config.ClientID == "" {
		return "", fmt.Errorf("%w: client_id is required", oidc.ErrInvalidClient)
	}
	if err := validateRedirectURI(c.config.RedirectURI); err != nil {
		return "", err
	}
	if request.State == "" {
		return "", fmt.Errorf("%w: state is required", oidc.ErrInvalidRequest)
	}
	if request.Nonce == "" {
		return "", fmt.Errorf("%w: nonce is required for an OIDC request", oidc.ErrInvalidRequest)
	}

	scopes := request.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	if !slices.Contains(scopes, "openid") {
		return "", fmt.Errorf("%w: scope must include openid", oidc.ErrInvalidRequest)
	}
	if c.metadata.ScopesSupported != nil {
		for _, scope := range scopes {
			if !slices.Contains(c.metadata.ScopesSupported, scope) {
				return "", fmt.Errorf("%w: unsupported scope %q", oidc.ErrUnsupported, scope)
			}
		}
	}
	if !slices.Contains(c.metadata.ResponseTypesSupported, "code") {
		return "", fmt.Errorf("%w: provider does not support response_type=code", oidc.ErrUnsupported)
	}
	// 声明支持 PKCE 的 OP 要求本 SDK 的公共客户端使用 S256。
	if c.config.ClientSecret == "" && request.CodeChallenge == "" && slices.Contains(c.metadata.CodeChallengeMethodsSupported, "S256") {
		return "", fmt.Errorf("%w: public client requires PKCE", oidc.ErrInvalidRequest)
	}
	if request.CodeChallenge == "" && request.CodeChallengeMethod != "" {
		return "", fmt.Errorf("%w: code_challenge is required", oidc.ErrInvalidRequest)
	}
	if request.CodeChallenge != "" && request.CodeChallengeMethod == "" {
		return "", fmt.Errorf("%w: code_challenge_method is required with code_challenge", oidc.ErrInvalidRequest)
	}
	if request.CodeChallengeMethod != "" && request.CodeChallengeMethod != "S256" {
		return "", fmt.Errorf("%w: only S256 PKCE is supported", oidc.ErrUnsupported)
	}

	endpoint, err := url.Parse(c.metadata.AuthorizationEndpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" {
		return "", fmt.Errorf("%w: invalid authorization endpoint", oidc.ErrInvalidRequest)
	}
	query := endpoint.Query()
	query.Set("client_id", c.config.ClientID)
	query.Set("redirect_uri", c.config.RedirectURI)
	query.Set("response_type", "code")
	query.Set("scope", strings.Join(scopes, " "))
	query.Set("state", request.State)
	query.Set("nonce", request.Nonce)
	if request.CodeChallenge != "" {
		query.Set("code_challenge", request.CodeChallenge)
		query.Set("code_challenge_method", request.CodeChallengeMethod)
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

func validateRedirectURI(raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: redirect_uri is required", oidc.ErrInvalidClient)
	}
	redirect, err := url.Parse(raw)
	if err != nil || redirect.Scheme == "" || redirect.Host == "" || redirect.Fragment != "" {
		return fmt.Errorf("%w: redirect_uri must be an absolute URL without fragment", oidc.ErrInvalidClient)
	}
	return nil
}
