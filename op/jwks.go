package op

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"

	"github.com/itmisx/oidc"
)

// publicKeySet 仅接收公钥。用公钥指纹作 kid，共用签名密钥的多个 OP 实例会生成相同标识。
func publicKeySet(key *rsa.PublicKey) (string, []byte, error) {
	encode := base64.RawURLEncoding.EncodeToString
	fingerprint := sha256.Sum256(x509.MarshalPKCS1PublicKey(key))
	kid := encode(fingerprint[:])
	jwk := oidc.JSONWebKey{
		KeyType:   "RSA",
		KeyID:     kid,
		Use:       "sig",
		Algorithm: "RS256",
		Modulus:   encode(key.N.Bytes()),
		Exponent:  encode(big.NewInt(int64(key.E)).Bytes()),
	}
	body, err := json.Marshal(oidc.JSONWebKeySet{Keys: []oidc.JSONWebKey{jwk}})
	return kid, body, err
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
