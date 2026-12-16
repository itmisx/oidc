package op

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/itmisx/oidc"
)

// AuthorizationHandler 返回 OP 的授权端点处理器。
// Handler 完成协议校验后调用业务 Authenticate，不负责实现账号密码登录页面。
func (p *Provider) AuthorizationHandler() http.Handler { return http.HandlerFunc(p.serveAuthorization) }

func (p *Provider) serveAuthorization(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, string(oidc.CodeInvalidRequest), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, string(oidc.CodeInvalidRequest), http.StatusBadRequest)
		return
	}
	for _, values := range query {
		if len(values) != 1 {
			http.Error(w, string(oidc.CodeInvalidRequest), http.StatusBadRequest)
			return
		}
	}

	// 先核对注册信息。回调地址未经确认时只能在 OP 本地报告错误。
	client, ok := p.clients[query.Get("client_id")]
	redirectURI := query.Get("redirect_uri")
	if !ok || !slices.Contains(client.RedirectURIs, redirectURI) {
		http.Error(w, string(oidc.CodeInvalidRequest), http.StatusBadRequest)
		return
	}

	// 注册时已校验地址。保留原始查询参数，成功和失败都回传同一个 state。
	redirect := func(name, value string) {
		callback, _ := url.Parse(redirectURI)
		params := callback.Query()
		params.Del("code")
		params.Del("error")
		params.Del("state")
		params.Set(name, value)
		if state := query.Get("state"); state != "" {
			params.Set("state", state)
		}
		callback.RawQuery = params.Encode()
		http.Redirect(w, r, callback.String(), http.StatusFound)
	}
	// 只将协议错误码写入回调，避免把认证或存储服务的内部错误发给客户端。
	fail := func(code oidc.ErrorCode) {
		redirect("error", string(code))
	}
	if problem := validateAuthorization(query, client); problem != "" {
		fail(problem)
		return
	}
	if client.Secret == "" && query.Get("code_challenge") == "" {
		fail(oidc.CodeInvalidRequest)
		return
	}
	if p.authenticate == nil {
		fail(oidc.CodeTemporarilyUnavailable)
		return
	}
	result, err := p.authenticate(r)
	if errors.Is(err, ErrLoginRequired) {
		// 静默授权不能展示登录页。没有配置登录页时也交给 RP 处理。
		if p.loginURL == nil || query.Get("prompt") == "none" {
			fail(oidc.CodeLoginRequired)
			return
		}
		// 只信任配置中的 OP 地址。保留原始授权参数，登录后重新执行全部校验。
		// 每次请求复制登录地址，避免不同浏览器的 return_url 相互覆盖。
		login := *p.loginURL
		params := login.Query()
		params.Set("return_url", p.paths.origin+p.paths.Authorization+"?"+r.URL.RawQuery)
		login.RawQuery = params.Encode()
		http.Redirect(w, r, login.String(), http.StatusFound)
		return
	}
	if err != nil || result.Subject == "" {
		fail(oidc.CodeAccessDenied)
		return
	}

	// 只在认证成功后签发授权码，state 交给 RP 核对，nonce 留给后续 ID Token。
	code, err := randomValue(32)
	if err != nil {
		fail(oidc.CodeServerError)
		return
	}
	// 先持久化授权事务，再通知 RP。存储失败时不能发出无法兑换的授权码。
	key := p.codeKey(code, client.ID, redirectURI, query.Get("code_challenge"))
	grant := AuthorizationCode{
		Subject:   result.Subject,
		Scope:     query.Get("scope"),
		Nonce:     query.Get("nonce"),
		ExpiresAt: time.Now().Add(time.Minute),
	}
	// 之前已校验客户端的 Scope 白名单。只复制本次请求的角色，避免业务修改切片影响换码。
	if slices.Contains(strings.Fields(grant.Scope), "roles") {
		grant.Roles = slices.Clone(result.Roles)
	}
	if err := p.codeStore.Save(r.Context(), key, grant); err != nil {
		fail(oidc.CodeServerError)
		return
	}
	redirect("code", code)
}

func validateAuthorization(query url.Values, client Client) oidc.ErrorCode {
	// OIDC 不允许将静默授权 none 与其他交互选项同时使用。
	if prompt := query.Get("prompt"); prompt != "none" && slices.Contains(strings.Fields(prompt), "none") {
		return oidc.CodeInvalidRequest
	}
	// 授权码流程允许 RP 省略 nonce（OIDC Core 3.1.2.1），例如 Grafana Generic OAuth。
	// 本 SDK 仍要求 state，供 RP 在回调时关联登录请求。
	if query.Get("state") == "" || query.Get("response_type") == "" {
		return oidc.CodeInvalidRequest
	}
	if query.Get("response_type") != "code" {
		return oidc.CodeUnsupportedResponseType
	}
	// 仅允许该客户端已获批准的权限，防止其它客户端借用全局声明的能力。
	scopes := strings.Split(query.Get("scope"), " ")
	if !slices.Contains(scopes, "openid") {
		return oidc.CodeInvalidScope
	}
	for _, scope := range scopes {
		if scope != "openid" && !slices.Contains(client.AllowedScopes, scope) {
			return oidc.CodeInvalidScope
		}
	}
	if query.Has("code_challenge") || query.Has("code_challenge_method") {
		// S256 结果是 32 字节摘要的无填充 Base64URL 编码。
		challenge := query.Get("code_challenge")
		digest, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
		if query.Get("code_challenge_method") != "S256" || len(challenge) != 43 || err != nil || len(digest) != 32 {
			return oidc.CodeInvalidRequest
		}
	}
	return ""
}

func randomValue(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}
