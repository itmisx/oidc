package op

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"

	"github.com/itmisx/oidc"
)

// validateSigningKey 只接受本 SDK 能签名的私钥：RSA 对应 RS256，P-256 椭圆曲线对应 ES256。
// 签名密钥必须由业务系统持久化后传入，SDK 不生成临时密钥。
func validateSigningKey(key crypto.Signer) error {
	switch key := key.(type) {
	case nil:
		return fmt.Errorf("oidc: signing key is required")
	case *rsa.PrivateKey:
		if key == nil || key.N == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
			return fmt.Errorf("oidc: invalid RSA signing key (minimum 2048 bits)")
		}
	case *ecdsa.PrivateKey:
		// JWA 把 ES256 绑定到 P-256，其他曲线对应 ES384 或 ES512，本 SDK 未实现。
		if key == nil || key.Curve != elliptic.P256() || key.D == nil ||
			key.D.Sign() <= 0 || key.D.Cmp(key.Curve.Params().N) >= 0 {
			return fmt.Errorf("oidc: invalid ECDSA signing key (ES256 requires P-256)")
		}
	default:
		return fmt.Errorf("oidc: unsupported signing key type %T", key)
	}
	return nil
}

// publicKeySet 仅接收公钥，签名算法随密钥类型确定。
// 用公钥指纹作 kid，共用签名密钥的多个 OP 实例会生成相同标识。
func publicKeySet(pub crypto.PublicKey) (algorithm, keyID string, document []byte, err error) {
	encode := base64.RawURLEncoding.EncodeToString
	var jwk oidc.JSONWebKey
	switch key := pub.(type) {
	case *rsa.PublicKey:
		fingerprint := sha256.Sum256(x509.MarshalPKCS1PublicKey(key))
		algorithm, keyID = "RS256", encode(fingerprint[:])
		jwk = oidc.JSONWebKey{
			KeyType:  "RSA",
			Modulus:  encode(key.N.Bytes()),
			Exponent: encode(big.NewInt(int64(key.E)).Bytes()),
		}
	case *ecdsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return "", "", nil, fmt.Errorf("oidc: encode ECDSA public key: %w", err)
		}
		fingerprint := sha256.Sum256(der)
		algorithm, keyID = "ES256", encode(fingerprint[:])
		// x、y 是定长的大端坐标，不足曲线长度时左侧补零。
		size := (key.Curve.Params().BitSize + 7) / 8
		x, y := make([]byte, size), make([]byte, size)
		key.X.FillBytes(x)
		key.Y.FillBytes(y)
		jwk = oidc.JSONWebKey{KeyType: "EC", Curve: "P-256", X: encode(x), Y: encode(y)}
	default:
		return "", "", nil, fmt.Errorf("oidc: unsupported signing key type %T", pub)
	}
	jwk.KeyID = keyID
	jwk.Use = "sig"
	jwk.Algorithm = algorithm
	document, err = json.Marshal(oidc.JSONWebKeySet{Keys: []oidc.JSONWebKey{jwk}})
	return algorithm, keyID, document, err
}

// JWKSHandler 发布公钥。私钥只在 OP 本地用于签名。
func (p *Provider) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(p.jwks)
	})
}
