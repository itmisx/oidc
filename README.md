# OIDC for Go

用 Go 实现 OpenID Connect 授权码流程。既可以给业务系统接入单点登录，也可以用已有的用户系统搭建身份提供方。

**Go 1.24.4+** · **仅依赖标准库** · **授权码 + PKCE（S256）** · **RS256 / ES256 签名**

[运行示例](#运行示例) · [看懂登录流程](#看懂登录流程) · [接入业务系统](#接入业务系统) · [搭建认证中心](#搭建认证中心) · [常见问题](#常见问题)

| 你想做什么 | 从这里开始 |
| --- | --- |
| 学习一次登录中发生了哪些 HTTP 请求 | [完整示例](examples/example.go) |
| 让订单系统通过认证中心登录 | [`rp` 依赖方](rp/client.go)，负责发起登录、验证身份 |
| 让已有用户系统为其他应用提供登录能力 | [`op` 身份提供方](op/provider.go)，负责确认用户、签发令牌 |

## 运行示例

在仓库根目录执行：

```bash
go run ./examples
```

示例自动启动一个本地 HTTPS 服务，用不同路由模拟认证中心和业务系统。Go 的 HTTP 客户端扮演浏览器，自动跟随重定向。无需准备证书、数据库或真实账号，运行结束后服务自动关闭。

控制台会依次打印 ① 到 ⑬。下面列出全部 13 个步骤，用省略号简写路由列表、Discovery 元数据和授权 URL 的查询参数。

```text
① [OP] 初始化身份提供方，Issuer = https://127.0.0.1:53538/oidc
② [OP] 注册协议路由
  …
③ [RP] 根据预先配置的 Issuer 发起 Discovery 请求
  [OP] 收到 GET /oidc/.well-known/openid-configuration
④ [RP] Issuer 校验通过，已保存以下元数据
  …
⑤ [RP] 生成 state、nonce 和 PKCE 挑战值，保留 verifier 用于换码
⑥ [RP] 引导浏览器访问 https://127.0.0.1:53538/oidc/authorize?…
  [OP] 收到 GET /oidc/authorize
  [OP] 用户未登录，302 跳转到登录页
  [登录页] 模拟 user-001 登录成功，302 返回原授权地址
  [OP] 收到 GET /oidc/authorize
⑦ [OP] 业务认证回调确认用户 user-001
⑧ [RP] state 校验通过，RP 后端向 Token 端点提交授权码和 verifier
  [OP] 收到 POST /oidc/token
⑨ [RP] 收到 Bearer Access Token，有效期 3600 秒，scope=openid profile email roles
⑩ [RP] 通过 Discovery 中的 jwks_uri 获取公钥，验证 ID Token
  [OP] 收到 GET /oidc/jwks
⑪ [RP] 签名和声明校验通过，用户标识为 (iss=https://127.0.0.1:53538/oidc, sub=user-001)，角色=[order_editor]
⑫ [RP] 使用 Access Token 请求 UserInfo，核对用户标识
  [OP] 收到 GET /oidc/userinfo
⑬ [RP] sub 一致，用户标识=user-001，姓名=张三，邮箱=zhangsan@example.com
```

每次运行的端口会变化。想观察权限如何影响结果，可以把示例中 `rp.AuthorizationRequest` 的 `Scopes` 改为 `[]string{"openid", "profile"}` 再运行。第 ⑪ 步角色变为 `[]`，第 ⑬ 步仍有姓名，邮箱会变为空字符串。

> 示例用固定用户 `user-001` 模拟从未登录到登录成功的过程，用局部变量保存一次登录的数据。真实应用需要接入自己的用户认证，并为每次登录分别保存和校验这些数据。

## 看懂登录流程

以「用公司账号登录订单系统」为例。用户先访问**订单系统（RP）**，点击登录后，浏览器才跳转到**公司认证中心（OP）**。

### 服务启动时，订单系统如何找到认证中心？

订单系统预先配置了签发方标识 `Issuer`，例如 `https://auth.example.com/oidc`。启动时调用 `rp.NewClient` 获取并缓存各端点的完整地址。这个过程无需浏览器参与。

```mermaid
sequenceDiagram
    participant RP as 订单系统 RP
    participant OP as 认证中心 OP
    RP->>OP: GET /oidc/.well-known/openid-configuration
    OP-->>RP: 返回授权、换码、公钥和用户资料地址
    RP->>RP: 校验 Issuer，缓存端点配置
```

### 用户点击登录后，浏览器如何跳转？

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant RP as 订单系统 RP
    participant OP as 认证中心 OP
    B->>RP: GET /orders 访问订单页
    RP-->>B: 显示「使用公司账号登录」入口
    B->>RP: GET /login 用户点击登录
    RP->>RP: 生成并保存 state、nonce、verifier，构造授权 URL
    RP-->>B: 302，跳转到 OP 的 /oidc/authorize
    B->>OP: GET /oidc/authorize，携带授权参数
    OP->>OP: 校验授权请求，调用 Authenticate
    opt 用户未登录且允许交互，已配置 LoginURL
        OP-->>B: 302 跳转到登录页，携带 return_url
        B->>B: 在业务登录页完成登录
        B->>OP: 返回原 /oidc/authorize，保留授权参数
        OP->>OP: 重新校验请求并确认登录身份
    end
    OP-->>B: 302，跳转到 RP 的 /callback
    B->>RP: GET /callback?code=…&state=…
    RP->>RP: 核对 state
    RP->>OP: POST /oidc/token，提交 code 和 verifier
    OP-->>RP: ID Token 和 Access Token
    opt 本地没有可用的验签公钥
        RP->>OP: GET /oidc/jwks
        OP-->>RP: 返回公钥集合
    end
    RP->>RP: 本地验证签名、签发方、受众、时间和 nonce
    opt 需要额外用户资料
        RP->>OP: GET /oidc/userinfo，携带 Access Token
        OP-->>RP: 返回授权范围内的资料
        RP->>RP: 确认两个来源的 sub 一致
    end
    RP->>RP: 根据 iss 和 sub 关联本地账号，建立业务登录状态
    RP-->>B: 返回登录成功结果
```

**对照本地示例**：`example.go` 省略了订单页和 RP 的登录入口。第 ⑥ 步由模拟浏览器直接访问授权 URL，随后经过认证中心的 `/login`，再返回授权端点。第 ⑬ 步打印用户资料后，回调返回 HTTP 204，实际业务中的登录状态由订单系统建立。

| 拿到的值 | 谁使用 | 用来做什么 |
| --- | --- | --- |
| 授权码 `code` | RP 后端 | 从浏览器回调取得，向 OP 兑换令牌。默认 60 秒有效，只能成功使用一次 |
| ID Token | RP 后端 | 验证这次登录的用户是谁。验签通过后，用 `(iss, sub)` 关联本地账号 |
| Access Token | RP 后端 | 访问受保护的资源，例如 UserInfo。示例中的访问令牌有效期为 1 小时 |

## 接入业务系统

在已有的 Go 模块中引入 SDK：

```bash
go get github.com/itmisx/oidc
```

以下片段使用 `github.com/itmisx/oidc/rp`。如果公司已经有兼容的 OP，只需接入 RP。先向认证中心注册应用，取得 `ClientID` 并登记回调地址。

### 1. 启动时创建一个客户端

```go
client, err := rp.NewClient(ctx, rp.Config{
    Issuer:      "https://auth.example.com/oidc",
    ClientID:    "order-web",
    RedirectURI: "https://order.example.com/callback",
})
if err != nil {
    return err
}
```

`NewClient` 会请求 Discovery 文档。后续请求直接使用文档里的完整 URL。复用这个客户端可以共享元数据和验签公钥缓存。若 OP 为应用分配了密钥，在后端配置 `ClientSecret`，SDK 换码时会使用 HTTP Basic。

### 2. 在 RP 的 /login 生成跳转地址

下面的变量每次登录都要重新生成。示例使用 Go 标准库的 `crypto/rand`、`crypto/sha256` 和 `encoding/base64`。

```go
state := rand.Text()
nonce := rand.Text()
verifier := rand.Text() + rand.Text()
digest := sha256.Sum256([]byte(verifier))

loginURL, err := client.AuthorizationURL(rp.AuthorizationRequest{
    State:               state,
    Nonce:               nonce,
    Scopes:              []string{"openid"},
    CodeChallenge:       base64.RawURLEncoding.EncodeToString(digest[:]),
    CodeChallengeMethod: "S256",
})
if err != nil {
    return err
}
```

**跳转前**，由业务系统把下表三个原值存入短期登录记录，绑定发起登录的浏览器会话。保存成功后，Gin 处理器调用 `c.Redirect(http.StatusFound, loginURL)`。

| RP 保存的值 | 什么时候用 | 谁负责检查 |
| --- | --- | --- |
| `state` | 收到回调时，与返回的值比较 | RP 业务代码 |
| `verifier` | 换码时提交原值。授权 URL 里只放它的 SHA-256 摘要 | OP 的 Token 端点 |
| `nonce` | 验证 ID Token 时传入原值 | RP 的 `VerifyIDToken` |

### 3. 在 RP 的 /callback 确认身份

先从当前浏览器会话取出并一次性消费对应的登录记录。检查回调中的 `state` 唯一且与记录匹配，再处理 `error` 或唯一的非空 `code`。完整的回调判断见 [example.go](examples/example.go)。

下列函数接收已检查的授权码和登录记录中的原值。它使用根包 `github.com/itmisx/oidc` 的公共类型。

```go
func finishLogin(ctx context.Context, client *rp.Client, code, verifier, nonce string) (*oidc.UserInfo, error) {
    tokens, err := client.Exchange(ctx, code, verifier)
    if err != nil {
        return nil, err
    }

    claims, err := client.VerifyIDToken(ctx, tokens.IDToken, nonce)
    if err != nil {
        return nil, err
    }

    // 需要用户资料时，SDK 会核对返回的 sub 与已验证的 sub。
    return client.UserInfo(ctx, tokens.AccessToken, claims.Subject)
}
```

如果只需要登录，验证成功后就可以用 `claims.Issuer` 和 `claims.Subject` 查询本地用户，建立业务会话。前端通过业务接口获取当前用户资料。示例将令牌留在 RP 后端。

## 搭建认证中心

> [!IMPORTANT]
> **默认存储仅适用于单机单实例。** 即使省略 `CodeStore` 和 `AccessTokenStore`，每个 Provider 也会创建独立的内存存储，进程重启后记录丢失。
> 分布式部署时，同一 Issuer 的所有实例须接入同一套共享存储（例如 Redis），并加载同一把持久化的 `SigningKey`。

`SigningKey` 必填，SDK 不会生成临时密钥。密钥类型决定签名算法，Discovery 的 `id_token_signing_alg_values_supported` 声明实际使用的算法：

| `SigningKey` 类型 | 算法 | 要求 |
| --- | --- | --- |
| `*rsa.PrivateKey` | RS256 | 至少 2048 位 |
| `*ecdsa.PrivateKey` | ES256 | 仅支持 P-256 曲线 |

```go
// 生产环境从持久化存储加载，同一 Issuer 的所有实例使用同一把密钥。
key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
provider, err := op.NewProvider(op.Config{SigningKey: key, Issuer: "https://auth.example.com/oidc"})
```

RP 侧无需配置，`VerifyIDToken` 按 JWKS 中的公钥类型验签，并要求令牌头部的 `alg` 与公钥类型一致。

下面的 Gin 示例注册上文的订单系统。业务系统提供两个函数，`currentUser` 确认谁已登录，`lookupUser` 根据用户标识查询资料。两个存储分别负责保存授权码和访问令牌对应的记录。

```go
import (
    "context"
    "crypto"
    "net/http"

    "github.com/gin-gonic/gin"
    "github.com/itmisx/oidc"
    "github.com/itmisx/oidc/op"
)

func registerOIDC(
    r gin.IRoutes,
    signingKey crypto.Signer,
    currentUser func(*http.Request) (op.AuthenticationResult, error),
    lookupUser func(context.Context, string) (oidc.UserInfo, error),
) error {
    provider, err := op.NewProvider(op.Config{
        Issuer: "https://auth.example.com/oidc",
        // 必填，从持久化存储加载的 RSA（RS256）或 P-256（ES256）私钥。
        SigningKey: signingKey,
        Clients: []op.Client{{
            ID:            "order-web",
            RedirectURIs:  []string{"https://order.example.com/callback"},
            AllowedScopes: []string{"profile", "email", "roles"},
        }},
        // 未登录时 currentUser 返回 op.AuthenticationResult{}, op.ErrLoginRequired，SDK 引导浏览器去登录。
        LoginURL: "https://example.com/login",
        // /authorize 确认登录用户，返回稳定的用户标识 sub 和当前应用的角色。
        Authenticate: currentUser,
        // 默认单机内存。多实例需共享授权码，/token 必须原子取出并删除记录。
        CodeStore: op.NewMemoryCodeStore(),
        // 默认单机内存。多实例需共享访问令牌记录，供 /userinfo 在有效期内重复查询。
        AccessTokenStore: op.NewMemoryAccessTokenStore(),
        // 使用已验证的授权记录查询用户资料，SDK 按 scope 筛选返回字段。
        UserInfo: func(ctx context.Context, grant op.AccessGrant) (oidc.UserInfo, error) {
            return lookupUser(ctx, grant.Subject)
        },
    })
    if err != nil {
        return err
    }

    // route.Path 已含 /oidc，传入根路由器即可。
    for _, route := range provider.Routes() {
        r.Handle(route.Method, route.Path, gin.WrapH(route.Handler))
    }
    return nil
}
```

### 四项配置如何串起一次登录

| 配置 | 什么时候调用 | 默认行为与接入要求 |
| --- | --- | --- |
| [`Authenticate`](op/authorization.go) | `/authorize` 校验请求后，取得 `Subject` 和当前应用的可选 `Roles` | 未配置时返回 `temporarily_unavailable`。返回 `op.ErrLoginRequired` 时按下文处理，其他错误或空标识返回 `access_denied` |
| [`CodeStore`](op/code_store.go) | `/authorize` 调用 `Save`，`/token` 调用 `Take` | 默认使用内存，授权码有效期 60 秒。自定义存储须原子地取出并删除记录，确保并发换码只成功一次 |
| [`AccessTokenStore`](op/access_token_store.go) | `/token` 调用 `Save`，`/userinfo` 根据令牌摘要调用 `Get` | 默认使用内存，访问令牌有效期 1 小时。读取后保留记录，允许重复获取资料 |
| [`UserInfo`](op/userinfo.go) | `/userinfo` 验证令牌后，按 `grant.Subject` 查询已获授权的资料 | 只申请 `openid` 时直接返回 `sub`。为客户端配置 `profile` 或 `email` 时，必须提供此回调，否则初始化失败 |

在[本地示例](examples/example.go)中，`Authenticate` 返回的 `user-001` 会先写入授权码记录，换码后再写入访问令牌记录。最终 `UserInfo` 收到的 `grant.Subject` 就是这个值。

### 未登录时如何跳转到登录页

当 `Authenticate` 返回 `op.AuthenticationResult{}, op.ErrLoginRequired` 时，SDK 会 302 跳到 `LoginURL`，并在查询参数 `return_url` 中携带完整的 OP 授权地址。登录页可以与 OP 跨域。请使用完整的 HTTPS 地址，已有查询参数会保留，`return_url` 由 SDK 填写。

1. 登录页读取并解析 `return_url`，严格核对协议、主机（含端口）和路径与预先配置的 OP 授权端点一致，拒绝含用户信息或片段的地址。不要直接跳转到任意传入的网址。
2. 业务系统完成登录，确保浏览器再次访问 OP 时，`Authenticate` 能识别当前用户。跨域登录页自己的 `sessionStorage` 不会自动随跳转发送给 OP。不要把会话凭证拼进 URL。
3. 浏览器返回校验后的 `return_url`，保留原查询参数。OP 重新检查请求和登录状态，成功后才将授权码发往 RP 的 `redirect_uri`。

未配置 `LoginURL` 或请求指定 `prompt=none` 时，未登录会向 RP 回传 `error=login_required` 和原始 `state`。明确拒绝授权可返回 `oidc.CodeAccessDenied`，不会进入登录页。

使用标准库时，将上面的注册循环替换为：

```go
for _, route := range provider.Routes() {
    mux.Handle(route.Method+" "+route.Path, route.Handler)
}
```

### 默认端点

当 Issuer 为 `https://auth.example.com/oidc` 时，SDK 会注册以下路由。

| HTTP 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/oidc/.well-known/openid-configuration` | 发布 Discovery 文档 |
| GET | `/oidc/authorize` | 确认用户并返回授权码 |
| POST | `/oidc/token` | 兑换令牌 |
| GET | `/oidc/jwks` | 发布验签公钥（RSA 或 EC） |
| GET、POST | `/oidc/userinfo` | 根据访问令牌返回用户资料 |

可以在 `op.Config` 中设置 `Endpoints: op.Endpoints{Token: "/access_token"}`。实际路由和 Discovery 中的地址都会使用 `/oidc/access_token`，前缀只填写在 Issuer 中。

### 如何在 ID Token 中返回应用角色

`roles` 是本库约定的扩展 Scope 和声明。OP 在目标客户端的 `AllowedScopes` 中允许 `"roles"`，RP 在授权时申请 `Scopes: []string{"openid", "roles"}`。只获取角色时无需配置 `UserInfo`。

OP 的 `currentUser` 根据已登录用户和已校验的 `client_id` 查询角色。例如订单系统的认证结果可以是：

```go
return op.AuthenticationResult{
    Subject: "user-001",
    Roles:   []string{"order_editor"},
}, nil
```

`/authorize` 将本次获准返回的角色快照保存到 `CodeStore`。`/token` 取出记录后将角色签入 ID Token。RP 在 `VerifyIDToken` 成功后读取 `claims.Roles`。`AccessTokenStore` 不保存角色，`/userinfo` 也不返回角色。

- 未获准的客户端申请 `roles` 会收到 `invalid_scope`。未申请或角色为空时，ID Token 省略该字段。
- 如果业务要求用户必须拥有某个角色才能登录，请在 `Authenticate` 中检查，拒绝时返回 `op.AuthenticationResult{}, oidc.CodeAccessDenied`。
- 已签发的角色快照不会随权限变更自动更新。需要立即撤权时，业务系统应使相关会话失效或重新检查权限。

**从 v0.0.1 升级**时，`Authenticate` 的返回类型从 `(string, error)` 改为 `(op.AuthenticationResult, error)`。无需角色时将原来的 `return userID, nil` 改为 `return op.AuthenticationResult{Subject: userID}, nil`。自定义授权码存储需要完整读写新增的 `Roles` 字段。

### 如何返回姓名和邮箱

默认的 `openid` 只返回 `sub`。需要更多字段时，OP 为客户端设置 `AllowedScopes`，同时通过 `op.Config.UserInfo` 查询用户资料。RP 在 `AuthorizationRequest.Scopes` 中申请所需权限。三个配置可以在[同一个示例](examples/example.go)中对照查看。

| RP 请求的 Scope | 可返回的字段 |
| --- | --- |
| `openid` | `sub` |
| `openid profile` | 额外返回 `name`、`preferred_username` |
| `openid email` | 额外返回 `email`、`email_verified` |

## 常见问题

**为什么换码成功后还要调用 VerifyIDToken？**

换码成功表示 RP 已收到令牌。验证身份还要检查签名、签发方、受众、有效期及本次登录的 nonce。RP 在本地验签，首次使用时从 JWKS 获取公钥，默认缓存 5 分钟。[验签实现](rp/verifier.go) · [公钥缓存](rp/jwks.go)

**如何判断失败原因？**

业务代码可用 `errors.Is(err, oidc.ErrInvalidGrant)` 判断错误类别，也可用 `errors.As` 提取协议错误码。[错误定义](errors.go)

| 现象 | 优先检查 |
| --- | --- |
| `invalid_scope` | 请求是否包含 `openid`，附加权限是否在该客户端的 `AllowedScopes` 中 |
| `invalid_grant` | 授权码是否过期或已使用，回调地址和 verifier 是否属于本次登录 |
| `ErrInvalidIssuer` | Issuer 是否逐字一致，包括路径和结尾的斜杠 |
| `ErrInvalidAudience` | ID Token 的受众是否包含本应用的 Client ID |

**多实例部署要配置什么？**

即使两个进程运行在同一台机器上，也各自拥有独立内存。假设负载均衡把连续两次请求分别发给实例 A 和 B：

| 请求如何分配 | 使用默认配置时的结果 | 多实例配置 |
| --- | --- | --- |
| A 签发授权码，B 处理换码 | B 查不到授权码，返回 `invalid_grant` | 实现共享的 [CodeStore](op/code_store.go)，保证 `Take` 原子取出并删除 |
| A 签发访问令牌，B 处理 UserInfo | B 查不到授权记录，返回 HTTP 401 `invalid_token` | 实现共享的 [AccessTokenStore](op/access_token_store.go)，按 `ExpiresAt` 设置过期时间 |
| A 签发 ID Token，B 提供 JWKS | 两个实例加载了不同的密钥，RP 找不到匹配的公钥 | 在所有实例加载同一把持久化签名密钥，并保持客户端注册配置一致 |

**目前支持哪些流程？**

当前实现聚焦授权码流程、S256 PKCE、RS256 与 ES256 签名和 JSON UserInfo。刷新令牌、统一登出和动态客户端注册尚未实现。

---

继续阅读 · [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) · [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) · [PKCE · RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)
