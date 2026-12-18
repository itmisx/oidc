// 在项目根目录执行 go run ./examples，观察从服务发现到获取用户资料的过程。
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/itmisx/oidc"
	"github.com/itmisx/oidc/op"
	"github.com/itmisx/oidc/rp"
)

func main() {
	if err := simulateOIDC(); err != nil {
		log.Fatal(err)
	}
}

// simulateOIDC 在本机模拟两个独立的角色。后续协议步骤可以继续复用这里的 OP 和 RP。
func simulateOIDC() error {
	// 随机分配本地端口，启动 HTTPS 服务。模拟挂载在 /oidc 下的业务服务。
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	issuer := server.URL + "/oidc" // 身份提供方（OP）的地址
	redirectURI := server.URL + "/callback"
	// 仅模拟一个浏览器的一次登录。真实系统必须按用户会话隔离登录状态。
	var loggedIn atomic.Bool

	// 通道只负责协调启动顺序和传递错误。RP 通过 HTTPS 获取 OP 的元数据。
	opReady := make(chan error)
	rpDone := make(chan error)

	go func() {
		fmt.Println("① [OP] 初始化身份提供方，Issuer =", issuer)
		// 签名密钥必须由业务系统提供。示例每次运行临时生成，真实部署从持久化存储加载，
		// 并让同一 Issuer 的所有实例使用同一把密钥。换成 rsa.GenerateKey(rand.Reader, 2048)
		// 即可改用 RS256，签名算法由密钥类型决定。
		signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			opReady <- fmt.Errorf("生成签名密钥失败：%w", err)
			return
		}
		// 业务系统预先注册 RP，并提供自己的用户认证逻辑。
		provider, err := op.NewProvider(op.Config{
			Issuer:     issuer,
			SigningKey: signingKey,
			LoginURL:   server.URL + "/login",
			Clients: []op.Client{{
				ID:            "example-web",
				RedirectURIs:  []string{redirectURI},
				AllowedScopes: []string{"profile", "email", "roles"},
			}},
			// Authenticate：/authorize 校验请求后，调用业务系统确认当前用户。
			// 首次未登录，通知 SDK 跳到 LoginURL。登录后浏览器会再次访问 /authorize。
			Authenticate: func(r *http.Request) (op.AuthenticationResult, error) {
				if !loggedIn.Load() {
					fmt.Println("  [OP] 用户未登录，302 跳转到登录页")
					return op.AuthenticationResult{}, op.ErrLoginRequired
				}
				fmt.Println("⑦ [OP] 业务认证回调确认用户 user-001")
				// 实际业务按用户和已校验的 client_id 查询角色，避免跨应用分配权限。
				result := op.AuthenticationResult{Subject: "user-001"}
				if r.URL.Query().Get("client_id") == "example-web" {
					result.Roles = []string{"order_editor"}
				}
				return result, nil
			},

			// 示例使用默认的单机内存存储。两个字段留空时，每个 Provider 也会各自创建一份，
			// 进程重启后记录丢失。分布式部署需为以下两项注入共享存储（如 Redis），
			// 并为同一 Issuer 的所有实例配置相同的持久化 SigningKey。

			// CodeStore：/authorize 用 Save 保存授权记录及已授权的角色快照，/token 用 Take 原子取出并删除。
			// 授权码有效期为 60 秒，只能成功兑换一次。
			CodeStore: op.NewMemoryCodeStore(),

			// AccessTokenStore：/token 以访问令牌摘要为键保存授权记录，/userinfo 可重复查询。
			AccessTokenStore: op.NewMemoryAccessTokenStore(),

			// UserInfo：/userinfo 验证访问令牌后，按 grant.Subject 查询用户资料。
			// SDK 按本次批准的 scope 过滤字段；仅申请 openid 时直接返回 sub，跳过此回调。
			UserInfo: func(ctx context.Context, grant op.AccessGrant) (oidc.UserInfo, error) {
				verified := true
				return oidc.UserInfo{
					Subject:           grant.Subject,
					Name:              "张三",
					PreferredUsername: "zhangsan",
					Email:             "zhangsan@example.com",
					EmailVerified:     &verified,
				}, nil
			},
		})
		if err != nil {
			opReady <- fmt.Errorf("OP 初始化失败：%w", err)
			return
		}

		// 所有协议端点由同一个 Provider 处理，ID Token 使用上面的 P-256 密钥按 ES256 签名。
		fmt.Println("② [OP] 注册协议路由")
		for _, route := range provider.Routes() {
			fmt.Printf("  [OP] 注册 %s %s\n", route.Method, route.Path)
			mux.HandleFunc(route.Method+" "+route.Path, func(w http.ResponseWriter, r *http.Request) {
				fmt.Printf("  [OP] 收到 %s %s\n", r.Method, r.URL.Path)
				route.Handler.ServeHTTP(w, r)
			})
		}
		opReady <- nil
	}()

	go func() {
		// 等待路由注册完成，避免 RP 提前请求而收到 404。
		if err := <-opReady; err != nil {
			rpDone <- err
			return
		}

		fmt.Println("③ [RP] 根据预先配置的 Issuer 发起 Discovery 请求")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client, err := rp.NewClient(ctx, rp.Config{
			Issuer:      issuer,
			ClientID:    "example-web",
			RedirectURI: redirectURI,
			// 使用信任本地测试证书的客户端，保留 HTTPS 证书校验。
			HTTPClient: server.Client(),
		})
		if err != nil {
			rpDone <- fmt.Errorf("RP 服务发现失败：%w", err)
			return
		}

		// NewClient 已校验文档中的 issuer 与预期值完全一致。
		// Metadata 读取缓存，便于观察后续步骤所需的端点和协议能力。
		metadata := client.Metadata()
		document, err := json.MarshalIndent(metadata, "", "  ")
		if err != nil {
			rpDone <- fmt.Errorf("格式化元数据失败：%w", err)
			return
		}
		fmt.Printf("④ [RP] Issuer 校验通过，已保存以下元数据\n%s\n", document)
		fmt.Println("⑤ [RP] 生成 state、nonce 和 PKCE 挑战值，保留 verifier 用于换码")
		// 示例只模拟一次登录，用局部变量保存本次请求。实际业务按浏览器会话保存。
		state, nonce := rand.Text(), rand.Text()
		verifier := rand.Text() + rand.Text()
		digest := sha256.Sum256([]byte(verifier))
		authorizationURL, err := client.AuthorizationURL(rp.AuthorizationRequest{
			State: state, Nonce: nonce,
			Scopes:              []string{"openid", "profile", "email", "roles"},
			CodeChallenge:       base64.RawURLEncoding.EncodeToString(digest[:]),
			CodeChallengeMethod: "S256",
		})
		if err != nil {
			rpDone <- fmt.Errorf("生成授权请求失败：%w", err)
			return
		}

		// 模拟业务登录页。这里已知本次完整授权地址，可直接精确比较。
		// 真实登录页必须校验返回地址并完成身份认证后才能继续。
		mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
			target := r.URL.Query().Get("return_url")
			if target != authorizationURL {
				http.Error(w, "invalid return_url", http.StatusBadRequest)
				return
			}
			fmt.Println("  [登录页] 模拟 user-001 登录成功，302 返回原授权地址")
			loggedIn.Store(true)
			http.Redirect(w, r, target, http.StatusFound)
		})

		// 回调路由属于 RP。先核对 state，再处理授权结果。
		mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			if len(query["state"]) != 1 || query.Get("state") != state {
				http.Error(w, "state mismatch", http.StatusBadRequest)
				return
			}
			// state 校验通过后再处理 OP 回传的协议错误。
			if query.Has("error") {
				switch oidc.ErrorCode(query.Get("error")) {
				case oidc.CodeAccessDenied:
					fmt.Println("[RP] 授权被拒绝")
				case oidc.CodeInvalidScope:
					fmt.Println("[RP] 申请的权限范围无效")
				default:
					fmt.Println("[RP] 授权失败")
				}
				http.Error(w, "authorization failed", http.StatusBadRequest)
				return
			}
			if len(query["code"]) != 1 || query.Get("code") == "" {
				http.Error(w, "invalid authorization code", http.StatusBadRequest)
				return
			}
			fmt.Println("⑧ [RP] state 校验通过，RP 后端向 Token 端点提交授权码和 verifier")
			// 使用回调请求的上下文。浏览器只接收处理结果，令牌留在 RP 后端。
			tokens, err := client.Exchange(r.Context(), query.Get("code"), verifier)
			if err != nil {
				fmt.Println("[RP] 换码失败", err)
				http.Error(w, "token exchange failed", http.StatusBadGateway)
				return
			}
			fmt.Printf("⑨ [RP] 收到 %s Access Token，有效期 %d 秒，scope=%s\n", tokens.TokenType, tokens.ExpiresIn, tokens.Scope)
			// 必须使用发起登录时保存的 nonce，不能从待验证的令牌中取期望值。
			fmt.Println("⑩ [RP] 通过 Discovery 中的 jwks_uri 获取公钥，验证 ID Token")
			claims, err := client.VerifyIDToken(r.Context(), tokens.IDToken, nonce)
			if err != nil {
				fmt.Println("[RP] 身份验证失败", err)
				http.Error(w, "invalid ID token", http.StatusUnauthorized)
				return
			}
			// 验签并核对声明后才能读取角色。未申请 roles 时此处为空。
			fmt.Printf("⑪ [RP] 签名和声明校验通过，用户标识为 (iss=%s, sub=%s)，角色=%v\n", claims.Issuer, claims.Subject, claims.Roles)
			fmt.Println("⑫ [RP] 使用 Access Token 请求 UserInfo，核对用户标识")
			info, err := client.UserInfo(r.Context(), tokens.AccessToken, claims.Subject)
			if err != nil {
				fmt.Println("[RP] 获取用户资料失败", err)
				http.Error(w, "userinfo failed", http.StatusBadGateway)
				return
			}
			fmt.Printf("⑬ [RP] sub 一致，用户标识=%s，姓名=%s，邮箱=%s\n", info.Subject, info.Name, info.Email)
			w.WriteHeader(http.StatusNoContent)
		})

		// 由 HTTP 客户端模拟浏览器访问授权地址并跟随 302 跳转。
		fmt.Println("⑥ [RP] 引导浏览器访问", authorizationURL)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
		if err != nil {
			rpDone <- err
			return
		}
		response, err := server.Client().Do(req)
		if err != nil {
			rpDone <- fmt.Errorf("访问授权端点失败：%w", err)
			return
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent || response.Request.URL.Path != "/callback" {
			rpDone <- fmt.Errorf("授权回调失败，HTTP %d", response.StatusCode)
			return
		}
		rpDone <- nil
	}()

	// 等 RP 完成整个流程后再关闭 HTTPS 服务。
	return <-rpDone
}
