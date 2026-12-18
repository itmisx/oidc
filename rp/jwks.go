package rp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"time"

	"github.com/itmisx/oidc"
)

// 每个 Client 只缓存自己信任的签发方的密钥，避免不同 OP 的同名 kid 相互覆盖。
type keyCache struct {
	gate        chan struct{}
	keys        map[string]crypto.PublicKey
	expires     time.Time
	nextRefresh time.Time
}

func newKeyCache() *keyCache {
	return &keyCache{gate: make(chan struct{}, 1)}
}

func (c *Client) verificationKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	cache := c.keys
	// 同一时刻只允许一个请求更新缓存，等待中的调用仍可通过上下文取消。
	select {
	case cache.gate <- struct{}{}:
		defer func() { <-cache.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(cache.expires) {
		if key := selectKey(cache.keys, kid); key != nil {
			return key, nil
		}
		// 未知 kid 可能意味着密钥轮换。限制额外刷新的频率。
		if kid == "" || now.Before(cache.nextRefresh) {
			return nil, fmt.Errorf("%w: no matching signing key", oidc.ErrInvalidIDToken)
		}
		cache.nextRefresh = now.Add(30 * time.Second)
	}
	keys, err := c.fetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	cache.keys = keys
	cache.expires = time.Now().Add(5 * time.Minute)
	key := selectKey(keys, kid)
	if key == nil {
		cache.nextRefresh = time.Now().Add(30 * time.Second)
		return nil, fmt.Errorf("%w: no matching signing key", oidc.ErrInvalidIDToken)
	}
	return key, nil
}

// 兼容没有 kid 的旧令牌，此时必须只有一把可用的验签公钥。
func selectKey(keys map[string]crypto.PublicKey, kid string) crypto.PublicKey {
	if kid != "" {
		return keys[kid]
	}
	if len(keys) == 1 {
		for _, key := range keys {
			return key
		}
	}
	return nil
}

func (c *Client) fetchKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	// 只从已经校验过的 Discovery 地址取公钥，不信任 JWT 头部提供的地址。
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metadata.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := c.doBackendRequest(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: request JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: JWKS returned HTTP %d", resp.StatusCode)
	}
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	var set oidc.JSONWebKeySet
	if len(body) > maxSize || json.Unmarshal(body, &set) != nil {
		return nil, fmt.Errorf("oidc: invalid JWKS document")
	}
	keys := make(map[string]crypto.PublicKey)
	for _, jwk := range set.Keys {
		if (jwk.Use != "" && jwk.Use != "sig") ||
			(jwk.KeyOps != nil && !slices.Contains(jwk.KeyOps, "verify")) {
			continue
		}
		key := publicKey(jwk)
		if key == nil {
			continue
		}
		if keys[jwk.KeyID] != nil {
			return nil, fmt.Errorf("%w: ambiguous signing key", oidc.ErrInvalidIDToken)
		}
		keys[jwk.KeyID] = key
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no usable RS256 or ES256 key", oidc.ErrInvalidIDToken)
	}
	return keys, nil
}

// publicKey 只接受本 SDK 能验签的公钥，JWKS 中的其他密钥按未知处理。
// 返回类型化的 nil 会让调用方的接口判空失效，因此逐个分支返回。
func publicKey(jwk oidc.JSONWebKey) crypto.PublicKey {
	switch jwk.KeyType {
	case "RSA":
		if jwk.Algorithm != "" && jwk.Algorithm != "RS256" {
			return nil
		}
		if key := rsaPublicKey(jwk); key != nil {
			return key
		}
	case "EC":
		if jwk.Algorithm != "" && jwk.Algorithm != "ES256" {
			return nil
		}
		if key := ecPublicKey(jwk); key != nil {
			return key
		}
	}
	return nil
}

// n、e 是大端无符号整数。RS256 要求模数至少 2048 位。
func rsaPublicKey(jwk oidc.JSONWebKey) *rsa.PublicKey {
	decode := base64.RawURLEncoding.Strict().DecodeString
	modulus, err := decode(jwk.Modulus)
	if err != nil || len(modulus) > 1024 {
		return nil
	}
	exponent, err := decode(jwk.Exponent)
	if err != nil || len(exponent) > 4 {
		return nil
	}
	n := new(big.Int).SetBytes(modulus)
	e := new(big.Int).SetBytes(exponent).Uint64()
	if n.BitLen() < 2048 || n.Bit(0) == 0 || e < 3 || e > 1<<31-1 || e%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: int(e)}
}

// x、y 是定长的大端坐标，ES256 固定使用 P-256，各 32 字节。
func ecPublicKey(jwk oidc.JSONWebKey) *ecdsa.PublicKey {
	if jwk.Curve != "P-256" {
		return nil
	}
	const size = 32
	decode := base64.RawURLEncoding.Strict().DecodeString
	x, err := decode(jwk.X)
	if err != nil || len(x) != size {
		return nil
	}
	y, err := decode(jwk.Y)
	if err != nil || len(y) != size {
		return nil
	}
	key := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}
	// 曲线外的坐标会让验签结果失去意义，ECDH 顺带拒绝无穷远点。
	if _, err := key.ECDH(); err != nil {
		return nil
	}
	return key
}
