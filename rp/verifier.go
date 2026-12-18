package rp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/itmisx/oidc"
)

// VerifyIDToken 验证授权码流程返回的 ID Token，支持 RS256 和 ES256。
// nonce 必须取自 RP 发起本次授权时保存的登录事务。验证成功后才可使用返回的用户身份。
func (c *Client) VerifyIDToken(ctx context.Context, raw, nonce string) (*oidc.IDTokenClaims, error) {
	if c == nil || c.keys == nil || c.config.ClientID == "" {
		return nil, oidc.ErrInvalidClient
	}
	if nonce == "" {
		return nil, fmt.Errorf("%w: expected nonce is required", oidc.ErrInvalidIDToken)
	}
	if len(raw) > 1<<20 || strings.ContainsAny(raw, " \t\r\n") {
		return nil, oidc.ErrInvalidIDToken
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, oidc.ErrInvalidIDToken
	}

	// 头部尚未验签，只用它选择密钥。算法由 SDK 固定，拒绝未实现的关键扩展。
	decode := base64.RawURLEncoding.Strict().DecodeString
	header, err := decode(parts[0])
	if err != nil {
		return nil, oidc.ErrInvalidIDToken
	}
	var jose struct {
		Algorithm string          `json:"alg"`
		KeyID     string          `json:"kid"`
		Critical  json.RawMessage `json:"crit"`
		B64       json.RawMessage `json:"b64"`
	}
	if json.Unmarshal(header, &jose) != nil || jose.Critical != nil || jose.B64 != nil ||
		(jose.Algorithm != "RS256" && jose.Algorithm != "ES256") {
		return nil, fmt.Errorf("%w: unsupported JWS header", oidc.ErrInvalidIDToken)
	}
	signature, err := decode(parts[2])
	if err != nil {
		return nil, oidc.ErrInvalidIDToken
	}
	key, err := c.verificationKey(ctx, jose.KeyID)
	if err != nil {
		return nil, err
	}

	// JWS 签名覆盖原始的 header.payload。重新序列化 JSON 可能改变字节顺序。
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := verifySignature(key, jose.Algorithm, digest[:], signature); err != nil {
		return nil, err
	}
	payload, err := decode(parts[1])
	if err != nil {
		return nil, oidc.ErrInvalidIDToken
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return nil, err
	}
	if err := c.validateClaims(claims, nonce, time.Now().Unix()); err != nil {
		return nil, err
	}
	return claims, nil
}

// verifySignature 要求令牌声明的算法与公钥类型一致，
// 否则攻击者可以改写 alg，诱导 RP 用另一种算法解释同一把公钥。
func verifySignature(key crypto.PublicKey, algorithm string, digest, signature []byte) error {
	invalid := fmt.Errorf("%w: signature verification failed", oidc.ErrInvalidIDToken)
	switch key := key.(type) {
	case *rsa.PublicKey:
		if algorithm != "RS256" || rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, signature) != nil {
			return invalid
		}
	case *ecdsa.PublicKey:
		// JWS 的 ES256 签名是两个定长大端整数拼接，不接受 ASN.1 编码。
		size := (key.Curve.Params().BitSize + 7) / 8
		if algorithm != "ES256" || len(signature) != 2*size {
			return invalid
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		if !ecdsa.Verify(key, digest, r, s) {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}

// JWT 允许 aud 是单个字符串或字符串数组，对外统一返回 []string。
func decodeClaims(payload []byte) (*oidc.IDTokenClaims, error) {
	var fields struct {
		oidc.IDTokenClaims
		Audience json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &fields) != nil {
		return nil, oidc.ErrInvalidIDToken
	}
	claims := &fields.IDTokenClaims
	aud := fields.Audience
	if len(aud) > 0 && aud[0] == '"' {
		var id string
		if json.Unmarshal(aud, &id) != nil {
			return nil, oidc.ErrInvalidAudience
		}
		claims.Audience = []string{id}
	} else if json.Unmarshal(aud, &claims.Audience) != nil {
		return nil, oidc.ErrInvalidAudience
	}
	return claims, nil
}

func (c *Client) validateClaims(m *oidc.IDTokenClaims, nonce string, now int64) error {
	// 签名有效只说明持有私钥的 OP 签发了令牌，还要确认接收方和登录事务。
	if m.Issuer != c.config.Issuer {
		return oidc.ErrInvalidIssuer
	}
	if !slices.Contains(m.Audience, c.config.ClientID) || slices.Contains(m.Audience, "") {
		return oidc.ErrInvalidAudience
	}
	// 多受众令牌必须显式指定当前客户端为获授权方。
	if (len(m.Audience) > 1 || m.AuthorizedParty != "") && m.AuthorizedParty != c.config.ClientID {
		return oidc.ErrInvalidAudience
	}
	if m.Expiry <= 0 || m.IssuedAt <= 0 {
		return fmt.Errorf("%w: missing or invalid exp or iat", oidc.ErrInvalidIDToken)
	}
	if now >= m.Expiry {
		return oidc.ErrTokenExpired
	}
	if m.IssuedAt > now || m.IssuedAt >= m.Expiry || m.NotBefore > now {
		return fmt.Errorf("%w: invalid token lifetime", oidc.ErrInvalidIDToken)
	}
	if strings.TrimSpace(m.Subject) == "" || len(m.Subject) > 255 {
		return fmt.Errorf("%w: invalid subject", oidc.ErrInvalidIDToken)
	}
	if m.Nonce != nonce {
		return fmt.Errorf("%w: nonce mismatch", oidc.ErrInvalidIDToken)
	}
	return nil
}
