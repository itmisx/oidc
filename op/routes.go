package op

import "net/http"

// Route 描述一条协议路由。Path 已包含 Issuer 的路径前缀，适合挂载到根路由器。
// Gin 可使用 r.Handle(route.Method, route.Path, gin.WrapH(route.Handler))。
type Route struct {
	Method  string
	Path    string
	Handler http.Handler
}

// Routes 返回已实现的协议端点。每次返回独立的列表，调用方可以按需注册。
func (p *Provider) Routes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: p.DiscoveryPath(), Handler: p.DiscoveryHandler()},
		{Method: http.MethodGet, Path: p.paths.Authorization, Handler: p.AuthorizationHandler()},
		{Method: http.MethodPost, Path: p.paths.Token, Handler: p.TokenHandler()},
		{Method: http.MethodGet, Path: p.paths.UserInfo, Handler: p.UserInfoHandler()},
		{Method: http.MethodPost, Path: p.paths.UserInfo, Handler: p.UserInfoHandler()},
		{Method: http.MethodGet, Path: p.paths.JWKS, Handler: p.JWKSHandler()},
	}
}
