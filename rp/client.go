package rp

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/itmisx/oidc"
)

// Config 保存 RP 信任的身份提供方和在该 OP 注册的客户端信息。
type Config struct {
	// Issuer 用于定位 Discovery 文档，并校验文档中的签发方身份。
	Issuer string
	// ClientID 是 OP 分配给应用的标识。
	ClientID string
	// ClientSecret 用于机密客户端在令牌端点认证，服务发现无需发送密钥。
	ClientSecret string
	// RedirectURI 是用户授权后浏览器返回应用的已注册地址。
	RedirectURI string
	// HTTPClient 可配置代理或受信任的证书。留空时使用 Discovery 的默认客户端。
	HTTPClient *http.Client
}

// Client 保存本地注册信息和从 OP 获取的服务发现结果。
type Client struct {
	config   Config
	metadata oidc.ProviderMetadata
	keys     *keyCache
}

// NewClient 在初始化时执行一次 Discovery。此步骤只需要 Issuer，
// 后续发起授权请求时才需要 ClientID 和 RedirectURI。
func NewClient(ctx context.Context, config Config) (*Client, error) {
	metadata, err := discover(ctx, config.Issuer, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &Client{config: config, metadata: *metadata, keys: newKeyCache()}, nil
}

// Metadata 返回初始化时获取的元数据副本，不会再次请求 OP。
func (c *Client) Metadata() oidc.ProviderMetadata {
	// 结构体按值复制后，切片仍共享底层数组，需单独复制以保护客户端缓存。
	m := c.metadata
	m.ResponseTypesSupported = slices.Clone(m.ResponseTypesSupported)
	m.SubjectTypesSupported = slices.Clone(m.SubjectTypesSupported)
	m.IDTokenSigningAlgValuesSupported = slices.Clone(m.IDTokenSigningAlgValuesSupported)
	m.ScopesSupported = slices.Clone(m.ScopesSupported)
	m.GrantTypesSupported = slices.Clone(m.GrantTypesSupported)
	m.TokenEndpointAuthMethodsSupported = slices.Clone(m.TokenEndpointAuthMethodsSupported)
	m.CodeChallengeMethodsSupported = slices.Clone(m.CodeChallengeMethodsSupported)
	return m
}

// doBackendRequest 复用业务方的传输配置，禁止后端请求跟随重定向转发凭证。
func (c *Client) doBackendRequest(req *http.Request) (*http.Response, error) {
	client := http.Client{Timeout: 10 * time.Second}
	if c.config.HTTPClient != nil {
		client = *c.config.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(req)
}
