package op

import (
	"cmp"
	"context"
	"crypto"
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/itmisx/oidc"
)

// ErrLoginRequired 由 Authenticate 返回，表示需要用户先登录，再继续授权。
const ErrLoginRequired = oidc.CodeLoginRequired

// AuthenticationResult 是业务系统对本次登录的认证结果。
type AuthenticationResult struct {
	Subject string // 必填，当前用户在此 Issuer 下的稳定标识
	// Roles 仅包含当前 client_id 对应的角色。留空不会自动拒绝登录。
	// SDK 仅在本次获准请求 roles 时将其写入 ID Token。
	Roles []string
}

// Config 保存 OP 的对外地址，避免请求中的 Host 头改变发布的身份。
type Config struct {
	// Issuer 可包含部署前缀，例如 https://auth.example.com/oidc。
	Issuer    string
	Endpoints Endpoints
	// Clients 是 OP 信任的 RP 注册信息。真实业务通常从数据库加载后传入。
	Clients []Client
	// CodeStore 默认使用单机内存，每个 Provider 独立保存授权码。
	// 多实例部署需共享存储并保证 Take 原子消费，否则跨实例换码会返回 invalid_grant。
	CodeStore AuthorizationCodeStore
	// AccessTokenStore 默认使用单机内存，进程重启后授权记录丢失。
	// 多实例部署需共享存储，否则其他实例处理 UserInfo 时会返回 invalid_token。
	AccessTokenStore AccessTokenStore
	// UserInfo 根据已验证的授权记录查询资料。未配置时只返回 sub。
	UserInfo func(context.Context, AccessGrant) (oidc.UserInfo, error)
	// SigningKey 是 ID Token 的签名私钥，必填，支持 *rsa.PrivateKey（RS256，至少 2048 位）
	// 和 *ecdsa.PrivateKey（ES256，仅 P-256）。密钥类型决定签名算法和 Discovery 声明。
	// 由业务系统持久化后传入，同一 Issuer 的所有实例必须加载相同的密钥，确保 JWKS 与签名匹配。
	SigningKey crypto.Signer
	// LoginURL 是业务登录页的完整 HTTPS 地址，可与 Issuer 跨域。
	// SDK 会追加 return_url，登录成功后由业务校验并跳回原授权端点。
	// 留空时 ErrLoginRequired 会作为 login_required 回传给 RP。
	LoginURL string
	// Authenticate 在授权请求通过协议校验后负责确认当前用户。
	// 未登录时返回 AuthenticationResult{}, op.ErrLoginRequired。其他错误或空标识仍表示拒绝授权。
	Authenticate func(*http.Request) (AuthenticationResult, error)
}

// Client 是一个已注册的 RP。redirect_uri 必须与授权请求完全一致。
type Client struct {
	ID string
	// Secret 留空表示公共客户端，必须使用 S256 PKCE。
	Secret       string
	RedirectURIs []string
	// AllowedScopes 为该客户端预先批准的附加权限，openid 默认允许。
	AllowedScopes []string
}

// Endpoints 中的路径追加在 Issuer 后，例如 /oidc 加 /token 得到 /oidc/token。
// Discovery 的路径由协议规定。必需端点留空时使用默认值。
type Endpoints struct {
	Authorization string // 默认 /authorize
	Token         string // 默认 /token
	JWKS          string // 默认 /jwks
	UserInfo      string // 默认 /userinfo
}

// DefaultEndpoints 返回独立的默认路径配置。
func defaultEndpoints() Endpoints {
	return Endpoints{
		Authorization: "/authorize",
		Token:         "/token",
		JWKS:          "/jwks",
		UserInfo:      "/userinfo",
	}
}

// withDefaults 只补齐留空的必需路径，保留调用方提供的覆盖值。
func (e Endpoints) withDefaults() Endpoints {
	defaults := defaultEndpoints()
	e.Authorization = cmp.Or(e.Authorization, defaults.Authorization)
	e.Token = cmp.Or(e.Token, defaults.Token)
	e.JWKS = cmp.Or(e.JWKS, defaults.JWKS)
	e.UserInfo = cmp.Or(e.UserInfo, defaults.UserInfo)
	return e
}

type resolvedPaths struct {
	Endpoints
	origin    string
	discovery string
}

// resolvePaths 生成包含部署前缀的完整路由。端点配置只允许静态路径，
// 防止 Gin 将冒号、星号或 ServeMux 将大括号解释为路由参数。
func (c Config) resolvePaths() (resolvedPaths, error) {
	issuer, err := oidc.ParseIssuer(c.Issuer)
	if err != nil {
		return resolvedPaths{}, err
	}
	prefix := strings.TrimSuffix(issuer.EscapedPath(), "/")
	if prefix != "" && (path.Clean(prefix) != prefix || prefix == "/" || strings.ContainsAny(prefix, ":*{}")) {
		return resolvedPaths{}, fmt.Errorf("%w: invalid route prefix", oidc.ErrInvalidIssuer)
	}
	wellKnown := prefix + oidc.DiscoverySuffix
	paths := c.Endpoints
	seen := map[string]bool{wellKnown: true}
	for _, endpoint := range []*string{&paths.Authorization, &paths.Token, &paths.JWKS, &paths.UserInfo} {
		suffix := *endpoint
		if suffix == "" {
			continue
		}
		if !strings.HasPrefix(suffix, "/") || suffix == "/" || path.Clean(suffix) != suffix ||
			strings.ContainsAny(suffix, "?#%:*{}\\ \t\r\n") || seen[prefix+suffix] {
			return resolvedPaths{}, fmt.Errorf("%w: invalid or duplicate endpoint path %q", oidc.ErrInvalidRequest, suffix)
		}
		*endpoint = prefix + suffix
		seen[*endpoint] = true
	}
	return resolvedPaths{Endpoints: paths, origin: issuer.Scheme + "://" + issuer.Host, discovery: wellKnown}, nil
}
