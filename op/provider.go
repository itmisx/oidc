package op

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/itmisx/oidc"
)

// Provider 保存已解析的路由和启动时生成的服务发现文档。
type Provider struct {
	issuer       string
	signingKey   *rsa.PrivateKey
	keyID        string
	jwks         []byte
	accessTokens AccessTokenStore
	userInfo     func(context.Context, AccessGrant) (oidc.UserInfo, error)
	paths        resolvedPaths
	document     []byte
	clients      map[string]Client
	loginURL     *url.URL
	authenticate func(*http.Request) (AuthenticationResult, error)
	codeStore    AuthorizationCodeStore
}

// NewProvider 初始化 OP。业务系统通过 Routes 将已实现的端点挂载到自己的路由器。
func NewProvider(config Config) (*Provider, error) {
	config.Endpoints = config.Endpoints.withDefaults()
	paths, err := config.resolvePaths()
	if err != nil {
		return nil, err
	}
	var loginURL *url.URL
	if config.LoginURL != "" {
		loginURL, err = url.Parse(config.LoginURL)
		if err != nil || loginURL.Scheme != "https" || loginURL.Hostname() == "" ||
			loginURL.User != nil || strings.ContainsAny(config.LoginURL, "# \t\r\n") {
			return nil, fmt.Errorf("%w: invalid HTTPS login URL", oidc.ErrInvalidRequest)
		}
		params, err := url.ParseQuery(loginURL.RawQuery)
		if err != nil || params.Has("return_url") {
			return nil, fmt.Errorf("%w: invalid login URL query or reserved return_url", oidc.ErrInvalidRequest)
		}
	}
	// 路由已包含 Issuer 的路径前缀，只需补上协议和主机名。
	metadata := oidc.ProviderMetadata{
		Issuer:                            config.Issuer,
		AuthorizationEndpoint:             paths.origin + paths.Authorization,
		TokenEndpoint:                     paths.origin + paths.Token,
		JWKSURI:                           paths.origin + paths.JWKS,
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		ScopesSupported:                   []string{"openid"},
		TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_basic"},
		CodeChallengeMethodsSupported:     []string{"S256"},
	}
	metadata.UserInfoEndpoint = paths.origin + paths.UserInfo
	clients := make(map[string]Client, len(config.Clients))
	for _, client := range config.Clients {
		if client.ID == "" || len(client.RedirectURIs) == 0 {
			return nil, fmt.Errorf("%w: client id and redirect URI are required", oidc.ErrInvalidClient)
		}
		if _, exists := clients[client.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate client %q", oidc.ErrInvalidClient, client.ID)
		}
		// 启动时检查回调地址并复制注册信息，避免外部修改已校验的白名单。
		client.RedirectURIs = slices.Clone(client.RedirectURIs)
		for _, raw := range client.RedirectURIs {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "# \t\r\n") ||
				(u.Scheme != "https" && u.Scheme != "http") {
				return nil, fmt.Errorf("%w: invalid redirect URI", oidc.ErrInvalidClient)
			}
		}
		// Discovery 声明所有已配置的能力，具体授权仍按客户端白名单检查。
		client.AllowedScopes = slices.Clone(client.AllowedScopes)
		for _, scope := range client.AllowedScopes {
			if scope == "openid" {
				continue
			}
			switch scope {
			case "roles":
				// 角色来自 Authenticate，单独申请 roles 无需配置 UserInfo。
			case "profile", "email":
				if config.UserInfo == nil {
					return nil, fmt.Errorf("%w: scope %q requires UserInfo", oidc.ErrUnsupported, scope)
				}
			default:
				return nil, fmt.Errorf("%w: unsupported scope %q", oidc.ErrUnsupported, scope)
			}
			if !slices.Contains(metadata.ScopesSupported, scope) {
				metadata.ScopesSupported = append(metadata.ScopesSupported, scope)
			}
		}
		clients[client.ID] = client
	}
	if err := metadata.Validate(config.Issuer); err != nil {
		return nil, err
	}
	// 文档只需编码一次，所有请求共享同一份只读数据。
	document, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("oidc: encode provider metadata: %w", err)
	}
	key := config.SigningKey
	if key == nil {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("oidc: generate signing key: %w", err)
		}
	} else if key.N == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, fmt.Errorf("oidc: invalid RSA signing key (minimum 2048 bits)")
	}
	if config.CodeStore == nil {
		config.CodeStore = NewMemoryCodeStore()
	}
	if config.AccessTokenStore == nil {
		config.AccessTokenStore = NewMemoryAccessTokenStore()
	}
	keyID, jwks, err := publicKeySet(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	provider := &Provider{
		loginURL:     loginURL,
		accessTokens: config.AccessTokenStore,
		userInfo:     config.UserInfo,
		keyID:        keyID,
		jwks:         jwks,
		codeStore:    config.CodeStore,
		issuer:       config.Issuer, signingKey: key,
		paths: paths, document: document, clients: clients, authenticate: config.Authenticate,
	}
	return provider, nil
}
