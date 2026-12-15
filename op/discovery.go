package op

import "net/http"

// DiscoveryPath 返回包含租户前缀的标准服务发现路径。
func (p *Provider) DiscoveryPath() string {
	return p.paths.discovery
}

// DiscoveryHandler 供需要单独挂载服务发现端点的业务使用。
func (p *Provider) DiscoveryHandler() http.Handler {
	return http.HandlerFunc(p.serveDiscovery)
}

// serveDiscovery 公开发布 OP 的元数据，RP 无需提交客户端密钥。
func (p *Provider) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(p.document)
}
