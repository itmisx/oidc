package op

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/itmisx/oidc"
)

// RFC 7636 规定 verifier 由 43 至 128 个 URI 非保留字符组成。
var verifierPattern = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")

// TokenHandler 接收 RP 后端提交的授权码，响应直接返回给 RP。
func (p *Provider) TokenHandler() http.Handler {
	return http.HandlerFunc(p.serveToken)
}

func (p *Provider) serveToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	fail := func(status int, reason oidc.ErrorCode) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]oidc.ErrorCode{"error": reason})
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(http.StatusMethodNotAllowed, oidc.CodeInvalidRequest)
		return
	}

	// 只读取表单正文，避免 URL 查询参数覆盖正文中的协议参数。
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		fail(http.StatusBadRequest, oidc.CodeInvalidRequest)
		return
	}
	form := r.PostForm
	for _, values := range form {
		if len(values) != 1 {
			fail(http.StatusBadRequest, oidc.CodeInvalidRequest)
			return
		}
	}
	if form.Get("grant_type") == "" || form.Has("client_secret") {
		fail(http.StatusBadRequest, oidc.CodeInvalidRequest)
		return
	}
	if form.Get("grant_type") != "authorization_code" {
		fail(http.StatusBadRequest, oidc.CodeUnsupportedGrantType)
		return
	}
	if form.Get("code") == "" || form.Get("redirect_uri") == "" {
		fail(http.StatusBadRequest, oidc.CodeInvalidRequest)
		return
	}
	client, ok := p.tokenClient(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"token\"")
		fail(http.StatusUnauthorized, oidc.CodeInvalidClient)
		return
	}

	// 授权时只传摘要，换码时才提交原文。OP 重新计算 S256，与授权码记录核对。
	var challenge string
	if form.Has("code_verifier") {
		verifier := form.Get("code_verifier")
		if !verifierPattern.MatchString(verifier) {
			fail(http.StatusBadRequest, oidc.CodeInvalidGrant)
			return
		}
		digest := sha256.Sum256([]byte(verifier))
		challenge = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	// 用换码请求重新计算索引。共享存储必须保证所有实例中只有一次 Take 能成功。
	key := p.codeKey(form.Get("code"), client.ID, form.Get("redirect_uri"), challenge)
	grant, err := p.codeStore.Take(r.Context(), key)
	if err != nil && !errors.Is(err, oidc.ErrInvalidGrant) {
		fail(http.StatusInternalServerError, oidc.CodeServerError)
		return
	}
	if err != nil || !time.Now().Before(grant.ExpiresAt) || grant.Subject == "" {
		fail(http.StatusBadRequest, oidc.CodeInvalidGrant)
		return
	}

	tokens, err := p.issueTokens(r.Context(), client.ID, grant)
	if err != nil {
		fail(http.StatusInternalServerError, oidc.CodeServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(tokens)
}

// tokenClient 根据注册信息区分公共客户端和使用 HTTP Basic 的机密客户端。
func (p *Provider) tokenClient(r *http.Request) (Client, bool) {
	id := r.PostForm.Get("client_id")
	if len(r.Header.Values("Authorization")) == 0 {
		client, ok := p.clients[id]
		return client, ok && client.Secret == ""
	}
	username, password, ok := r.BasicAuth()
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return Client{}, false
	}
	// OAuth 2.0 要求先分别对客户端标识和密钥做表单编码，再进行 Basic 编码。
	name, err := url.QueryUnescape(username)
	if err != nil || (id != "" && id != name) {
		return Client{}, false
	}
	secret, err := url.QueryUnescape(password)
	client, ok := p.clients[name]
	return client, err == nil && ok && client.Secret != "" &&
		subtle.ConstantTimeCompare([]byte(secret), []byte(client.Secret)) == 1
}

func (p *Provider) issueTokens(ctx context.Context, clientID string, grant AuthorizationCode) (*oidc.TokenResponse, error) {
	now := time.Now()
	const lifetime = time.Hour
	expires := now.Add(lifetime)
	claims := oidc.IDTokenClaims{
		Issuer:   p.issuer,
		Subject:  grant.Subject,
		Audience: []string{clientID},
		IssuedAt: now.Unix(),
		Expiry:   expires.Unix(),
		// 请求带 nonce 时原样签入 ID Token，省略时由 omitempty 跳过该声明。
		Nonce: grant.Nonce,
	}
	// 换码时再次核对授权范围和当前客户端配置。角色只进入已签名的 ID Token。
	if slices.Contains(strings.Fields(grant.Scope), "roles") && slices.Contains(p.clients[clientID].AllowedScopes, "roles") {
		claims.Roles = grant.Roles
	}
	idToken, err := p.signIDToken(claims)
	if err != nil {
		return nil, err
	}
	// Access Token 是随机的不透明字符串，服务端只保存摘要与授权信息。
	accessToken, err := randomValue(32)
	if err != nil {
		return nil, err
	}
	// 升级前签发的授权码只支持 openid，缺少 scope 字段时沿用原权限。
	if grant.Scope == "" {
		grant.Scope = "openid"
	}
	err = p.accessTokens.Save(ctx, accessTokenKey(accessToken), AccessGrant{
		Issuer: p.issuer, Subject: grant.Subject, ClientID: clientID,
		Scope: grant.Scope, ExpiresAt: expires,
	})
	if err != nil {
		return nil, err
	}
	return &oidc.TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(lifetime / time.Second),
		IDToken:     idToken,
		Scope:       grant.Scope,
	}, nil
}

// signIDToken 按 JWS 紧凑格式签名，签名输入是编码后的头部和载荷，中间用点分隔。
func (p *Provider) signIDToken(claims oidc.IDTokenClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	// kid 让 RP 在同一签发方的公钥集合里选出对应的验签公钥。
	header, err := json.Marshal(map[string]string{"alg": p.algorithm, "typ": "JWT", "kid": p.keyID})
	if err != nil {
		return "", err
	}
	input := encode(header) + "." + encode(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := p.sign(digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + encode(signature), nil
}

// sign 按 JWA 规定编码签名。RS256 和 ES256 都以 SHA-256 作摘要，
// 但 ES256 要求输出定长的 r‖s，而不是 crypto.Signer 默认的 ASN.1 编码。
func (p *Provider) sign(digest []byte) ([]byte, error) {
	switch key := p.signingKey.(type) {
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		signature := make([]byte, 2*size)
		r.FillBytes(signature[:size])
		s.FillBytes(signature[size:])
		return signature, nil
	}
	return nil, fmt.Errorf("oidc: unsupported signing key type %T", p.signingKey)
}
