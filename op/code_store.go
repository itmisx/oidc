package op

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/itmisx/oidc"
)

// AuthorizationCode 保存换码后签发 ID Token 所需的信息。客户端等绑定信息已包含在存储键中。
type AuthorizationCode struct {
	Roles     []string  `json:"roles,omitempty"` // 授权时的应用角色快照，仅用于签发 ID Token
	Scope     string    `json:"scope"`           // 本次批准的权限，换码时原样传递给访问令牌
	Subject   string    `json:"sub"`
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuthorizationCodeStore 由同一签发方的多个实例共享。key 是 SDK 计算的摘要。
type AuthorizationCodeStore interface {
	// Save 仅在键不存在时写入，按 ExpiresAt 设置过期时间。Redis 可用 SET NX PXAT。
	Save(ctx context.Context, key string, grant AuthorizationCode) error
	// Take 必须原子地取出并删除记录。Redis 6.2+ 可用 GETDEL。
	// 键不存在或已过期时返回 oidc.ErrInvalidGrant，存储故障返回其他错误。
	Take(ctx context.Context, key string) (AuthorizationCode, error)
}

// codeKey 让两端独立计算同一个索引。任一绑定值不匹配时，原授权码仍可正常使用。
// 每个字段加长度前缀，避免不同字段组合拼接出相同输入。
func (p *Provider) codeKey(code, clientID, redirectURI, challenge string) string {
	hash := sha256.New()
	for _, field := range []string{p.issuer, code, clientID, redirectURI, challenge} {
		fmt.Fprintf(hash, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

type memoryCodeStore struct {
	mu    sync.Mutex
	codes map[string]AuthorizationCode
}

// NewMemoryCodeStore 创建进程内存储，可供同一进程中的多个 Provider 共用。
func NewMemoryCodeStore() AuthorizationCodeStore {
	return &memoryCodeStore{codes: make(map[string]AuthorizationCode)}
}

func (s *memoryCodeStore) Save(ctx context.Context, key string, grant AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := s.codes[key]; exists {
		return errors.New("oidc: duplicate authorization code")
	}
	s.codes[key] = grant
	// 用户放弃登录时也要清理记录，避免旧定时器删除后来写入的新记录。
	time.AfterFunc(time.Until(grant.ExpiresAt), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if current, ok := s.codes[key]; ok && !time.Now().Before(current.ExpiresAt) {
			delete(s.codes, key)
		}
	})
	return nil
}

func (s *memoryCodeStore) Take(ctx context.Context, key string) (AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AuthorizationCode{}, err
	}
	grant, ok := s.codes[key]
	delete(s.codes, key)
	if !ok || !time.Now().Before(grant.ExpiresAt) {
		return AuthorizationCode{}, oidc.ErrInvalidGrant
	}
	return grant, nil
}
