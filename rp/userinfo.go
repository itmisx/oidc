package rp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/itmisx/oidc"
)

// UserInfo 获取用户资料。expectedSubject 必须来自 VerifyIDToken 已验证的 sub。
func (c *Client) UserInfo(ctx context.Context, accessToken, expectedSubject string) (*oidc.UserInfo, error) {
	if c == nil {
		return nil, oidc.ErrInvalidClient
	}
	if c.metadata.UserInfoEndpoint == "" {
		return nil, fmt.Errorf("%w: missing userinfo_endpoint", oidc.ErrUnsupported)
	}
	if expectedSubject == "" {
		return nil, fmt.Errorf("%w: missing verified subject", oidc.ErrInvalidIDToken)
	}
	if accessToken == "" || strings.ContainsAny(accessToken, " \t\r\n") {
		return nil, oidc.ErrInvalidToken
	}
	// 使用 Discovery 返回的完整地址，令牌只放在请求头中。
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metadata.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.doBackendRequest(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: request userinfo: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, oidc.CodeInvalidToken
	case http.StatusForbidden:
		return nil, oidc.CodeInsufficientScope
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("oidc: userinfo returned HTTP %d", resp.StatusCode)
	}

	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	var info oidc.UserInfo
	if len(body) > maxSize || json.Unmarshal(body, &info) != nil {
		return nil, fmt.Errorf("oidc: invalid userinfo response")
	}
	// OIDC Core 5.3.2 要求逐字匹配 sub，避免给已登录用户关联其他人的资料。
	if info.Subject != expectedSubject {
		return nil, fmt.Errorf("%w: userinfo subject mismatch", oidc.ErrInvalidToken)
	}
	return &info, nil
}
