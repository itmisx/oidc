package oidc

// TokenResponse 表示 OAuth 2.0 Token 端点返回的令牌响应。
type TokenResponse struct {
	// AccessToken 是授权服务器签发的访问令牌。
	// 客户端使用该令牌访问受保护的资源。
	AccessToken string `json:"access_token"`

	// TokenType 表示访问令牌的类型。
	// 对于标准 Bearer 令牌，该值通常为 "Bearer"。
	TokenType string `json:"token_type"`

	// ExpiresIn 表示访问令牌的有效期，单位为秒。
	// 如果授权服务器未返回该字段，则省略。
	ExpiresIn int64 `json:"expires_in,omitempty"`

	// RefreshToken 是用于获取新访问令牌的刷新令牌。
	// 该字段为可选字段，是否签发取决于授权服务器的策略。
	RefreshToken string `json:"refresh_token,omitempty"`

	// IDToken 是包含已认证用户身份声明的 JWT。
	// 当授权请求包含 "openid" scope 时，授权服务器会根据协议流程返回该令牌。
	// RP 必须验证 ID Token 后，才能信任其中的身份信息。
	IDToken string `json:"id_token,omitempty"`

	// Scope 表示本次授权实际授予的权限范围，多个 Scope 之间使用空格分隔。
	// 如果实际授予的 Scope 与请求的 Scope 相同，该字段可以省略。
	Scope string `json:"scope,omitempty"`
}

// UserInfo 表示 OpenID Connect UserInfo 端点返回的用户信息。
// 具体返回哪些字段取决于请求的 Scope 和授权服务器的策略。
type UserInfo struct {
	// Subject 是用户在当前 Issuer 命名空间中的唯一标识。
	// 对应 OIDC 标准声明 "sub"。
	Subject string `json:"sub"`

	// Name 表示用户的全名。
	// 如果授权服务器没有提供该信息，则省略。
	Name string `json:"name,omitempty"`

	// PreferredUsername 表示用户偏好的用户名。
	// 该值不保证唯一，不能直接作为用户的全局唯一标识。
	PreferredUsername string `json:"preferred_username,omitempty"`

	// Email 表示用户的电子邮箱地址。
	// 如果授权服务器没有提供该信息，则省略。
	Email string `json:"email,omitempty"`

	// EmailVerified 表示用户的电子邮箱地址是否已通过验证。
	// true 表示已验证，false 表示未验证，nil 表示未提供该声明。
	EmailVerified *bool `json:"email_verified,omitempty"`
}

// IDTokenClaims 表示 OpenID Connect ID Token 中的标准声明和扩展声明。
//
// 该结构体仅用于承载解析后的声明信息。
// 将 JWT 解析为该结构体并不代表 Token 已通过签名和有效性验证。
type IDTokenClaims struct {
	// Issuer 表示签发该 ID Token 的身份提供方。
	// 对应标准声明 "iss"。
	// RP 必须验证其值与预期的 Issuer 完全一致。
	Issuer string `json:"iss"`

	// Subject 表示经过身份认证的用户标识。
	// 对应标准声明 "sub"。
	// 该标识在当前 Issuer 的范围内必须具有唯一性，且不得重新分配给其他用户。
	Subject string `json:"sub"`

	// Audience 表示该 ID Token 的预期接收方。
	// 对应标准声明 "aud"，通常包含 RP 的 client_id。
	// VerifyIDToken 将字符串和字符串数组两种格式统一为切片。
	Audience []string `json:"aud"`

	// AuthorizedParty 表示获授权的客户端，多受众时用它确认当前 RP。
	AuthorizedParty string `json:"azp,omitempty"`

	// NotBefore 是令牌开始生效的时间，单位为 Unix 秒。
	NotBefore int64 `json:"nbf,omitempty"`

	// Expiry 表示 ID Token 的过期时间。
	// 对应标准声明 "exp"，使用 Unix 时间戳，单位为秒。
	// RP 必须检查 Token 是否已经过期。
	Expiry int64 `json:"exp"`

	// IssuedAt 表示 ID Token 的签发时间。
	// 对应标准声明 "iat"，使用 Unix 时间戳，单位为秒。
	IssuedAt int64 `json:"iat"`

	// Nonce 表示与本次身份认证请求关联的随机字符串。
	// 对应标准声明 "nonce"。
	// 如果 RP 在认证请求中发送了 nonce，则必须验证 ID Token 中的 nonce 与其一致。
	Nonce string `json:"nonce,omitempty"`

	// Roles 是本库扩展的应用角色快照。RP 仅在 VerifyIDToken 成功后使用。
	Roles []string `json:"roles,omitempty"`
}

// ProviderMetadata 表示 OpenID Provider 的服务发现元数据。
// OP 将这些字段序列化为 Discovery 文档，RP 解析同一份文档并校验 Issuer。
type ProviderMetadata struct {
	// Issuer 是 OP 的唯一标识，必须与预期的 Issuer 完全一致。
	Issuer string `json:"issuer"`

	// AuthorizationEndpoint 是用户授权端点。
	// RP 将用户浏览器重定向到该地址，开始登录和授权流程。
	AuthorizationEndpoint string `json:"authorization_endpoint"`

	// TokenEndpoint 是令牌端点。
	// RP 使用该地址通过授权码等授权方式获取令牌。
	TokenEndpoint string `json:"token_endpoint"`

	// UserInfoEndpoint 是用户信息端点。
	// RP 可以使用 Access Token 获取已授权的用户信息。
	UserInfoEndpoint string `json:"userinfo_endpoint,omitempty"`

	// JWKSURI 是 OP 的 JSON Web Key Set 地址。
	// RP 可以通过该地址获取公钥，用于验证 ID Token 的签名。
	JWKSURI string `json:"jwks_uri"`

	// ResponseTypesSupported 表示 OP 支持的授权响应类型。
	// 例如 "code" 表示支持 Authorization Code Flow。
	ResponseTypesSupported []string `json:"response_types_supported"`

	// SubjectTypesSupported 表示 OP 支持的用户标识类型。
	// 常见值包括 "public" 和 "pairwise"。
	SubjectTypesSupported []string `json:"subject_types_supported"`

	// IDTokenSigningAlgValuesSupported 表示 OP 支持的 ID Token 签名算法。
	// 例如 "RS256"、"ES256"。
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`

	// ScopesSupported 表示 OP 支持的 Scope。
	// 例如 "openid"、"profile"、"email"。
	ScopesSupported []string `json:"scopes_supported,omitempty"`

	// GrantTypesSupported 表示 OP 支持的授权类型。
	// 例如 "authorization_code"、"refresh_token"。
	GrantTypesSupported []string `json:"grant_types_supported,omitempty"`

	// TokenEndpointAuthMethodsSupported 表示 Token 端点支持的客户端认证方式。
	// 例如 "client_secret_basic"、"client_secret_post"。
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`

	// CodeChallengeMethodsSupported 声明授权端点支持的 PKCE 挑战算法。
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`
}
