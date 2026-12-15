package op

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/itmisx/oidc"
)

// UserInfoHandler 通过 Authorization 请求头接收 Bearer 访问令牌，支持 GET 和 POST。
func (p *Provider) UserInfoHandler() http.Handler {
	return http.HandlerFunc(p.serveUserInfo)
}

func (p *Provider) serveUserInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// 存储可能由不同签发方共享。即使存储尚未清理记录，也要检查签发方和有效期。
	grant, err := p.accessTokens.Get(r.Context(), accessTokenKey(token))
	if err != nil && !errors.Is(err, oidc.ErrInvalidToken) && !errors.Is(err, oidc.ErrTokenExpired) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, registered := p.clients[grant.ClientID]
	if err != nil || !registered || grant.Issuer != p.issuer || grant.Subject == "" || !time.Now().Before(grant.ExpiresAt) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q", string(oidc.CodeInvalidToken)))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	scopes := strings.Fields(grant.Scope)
	if !slices.Contains(scopes, "openid") {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error=%q, scope="openid"`, string(oidc.CodeInsufficientScope)))
		w.WriteHeader(http.StatusForbidden)
		return
	}

	// sub 取自签发 ID Token 时的同一授权记录。额外资料同时受本次授权和客户端配置限制。
	info := oidc.UserInfo{Subject: grant.Subject}
	profile := slices.Contains(scopes, "profile") && slices.Contains(client.AllowedScopes, "profile")
	email := slices.Contains(scopes, "email") && slices.Contains(client.AllowedScopes, "email")
	if p.userInfo != nil && (profile || email) {
		data, err := p.userInfo(r.Context(), grant)
		if err != nil || (data.Subject != "" && data.Subject != grant.Subject) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if profile {
			info.Name = data.Name
			info.PreferredUsername = data.PreferredUsername
		}
		if email {
			info.Email = data.Email
			info.EmailVerified = data.EmailVerified
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(info)
}
