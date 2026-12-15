package oidc

// JSONWebKeySet 是 jwks_uri 返回的公钥集合。
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// JSONWebKey 仅描述 RSA 验签所需的公开字段。n 和 e 使用无填充 Base64URL 编码。
type JSONWebKey struct {
	KeyType   string   `json:"kty"`
	KeyID     string   `json:"kid,omitempty"`
	Use       string   `json:"use,omitempty"`
	Algorithm string   `json:"alg,omitempty"`
	KeyOps    []string `json:"key_ops,omitempty"`
	Modulus   string   `json:"n"`
	Exponent  string   `json:"e"`
}
