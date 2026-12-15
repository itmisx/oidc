package op

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/itmisx/oidc"
)

// AccessGrant 是访问令牌对应的授权记录。Scope 来自授权阶段，不能由 UserInfo 请求覆盖。
type AccessGrant struct {
	Issuer    string    `json:"iss"`
	Subject   string    `json:"sub"`
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AccessTokenStore 以令牌的 SHA-256 摘要为键。与一次性授权码不同，访问令牌在有效期内可以重复查询。
type AccessTokenStore interface {
	// Save 保存到 ExpiresAt，跨进程部署时可由业务方实现 Redis 存储。
	Save(ctx context.Context, key string, grant AccessGrant) error
	// Get 找不到记录时返回 oidc.ErrInvalidToken，其他错误视为存储异常。
	Get(ctx context.Context, key string) (AccessGrant, error)
}

func accessTokenKey(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

type memoryAccessTokenStore struct {
	grants sync.Map
}

// NewMemoryAccessTokenStore 供同一进程内的 Provider 共享访问令牌记录。
func NewMemoryAccessTokenStore() AccessTokenStore {
	return &memoryAccessTokenStore{}
}

func (s *memoryAccessTokenStore) Save(ctx context.Context, key string, grant AccessGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.grants.Store(key, grant)
	time.AfterFunc(time.Until(grant.ExpiresAt), func() {
		s.grants.CompareAndDelete(key, grant)
	})
	return nil
}

func (s *memoryAccessTokenStore) Get(ctx context.Context, key string) (AccessGrant, error) {
	if err := ctx.Err(); err != nil {
		return AccessGrant{}, err
	}
	value, ok := s.grants.Load(key)
	if !ok {
		return AccessGrant{}, oidc.ErrInvalidToken
	}
	return value.(AccessGrant), nil
}
