package oidc

// JSONWebKeySet 是 jwks_uri 返回的公钥集合。
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// JSONWebKey 仅描述验签所需的公开字段。RSA 使用 n 和 e，
// 椭圆曲线使用 crv、x 和 y。二进制字段均为无填充 Base64URL 编码。
type JSONWebKey struct {
	KeyType   string   `json:"kty"`
	KeyID     string   `json:"kid,omitempty"`
	Use       string   `json:"use,omitempty"`
	Algorithm string   `json:"alg,omitempty"`
	KeyOps    []string `json:"key_ops,omitempty"`
	Modulus   string   `json:"n,omitempty"`
	Exponent  string   `json:"e,omitempty"`
	Curve     string   `json:"crv,omitempty"`
	X         string   `json:"x,omitempty"`
	Y         string   `json:"y,omitempty"`
}
