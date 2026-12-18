package oidc

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// DiscoverySuffix 必须追加在 Issuer 的路径之后，包括多租户部署中的租户路径。
const DiscoverySuffix = "/.well-known/openid-configuration"

// ParseIssuer 只校验标识。比较 Issuer 时应使用原始字符串，保留尾部斜杠。
func ParseIssuer(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?# \t\r\n") {
		return nil, fmt.Errorf("%w: expected HTTPS URL without credentials, query or fragment", ErrInvalidIssuer)
	}
	return u, nil
}

// Validate 检查授权码流程依赖的元数据。各端点可以部署在不同的 HTTPS 主机上。
// issuer 是调用方预先信任的签发方标识，必须与文档中的值完全一致。
func (m *ProviderMetadata) Validate(issuer string) error {
	if _, err := ParseIssuer(issuer); err != nil {
		return err
	}
	if m.Issuer != issuer {
		return fmt.Errorf("%w: discovery issuer %q does not match %q", ErrInvalidIssuer, m.Issuer, issuer)
	}
	for _, endpoint := range []struct{ name, address string }{
		{"authorization_endpoint", m.AuthorizationEndpoint},
		{"token_endpoint", m.TokenEndpoint},
		{"jwks_uri", m.JWKSURI},
		{"userinfo_endpoint", m.UserInfoEndpoint},
	} {
		if endpoint.name == "userinfo_endpoint" && endpoint.address == "" {
			continue
		}
		u, err := url.Parse(endpoint.address)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(endpoint.address, "# \t\r\n") {
			return fmt.Errorf("%w: invalid HTTPS URL for %s", ErrInvalidRequest, endpoint.name)
		}
	}

	// code 表示浏览器返回授权码，authorization_code 表示用授权码换取令牌。
	// grant_types_supported 可省略，规范的默认值包含 authorization_code。
	if !slices.Contains(m.ResponseTypesSupported, "code") ||
		(m.GrantTypesSupported != nil && !slices.Contains(m.GrantTypesSupported, "authorization_code")) {
		return fmt.Errorf("%w: authorization code flow", ErrUnsupported)
	}
	if !slices.Contains(m.SubjectTypesSupported, "public") && !slices.Contains(m.SubjectTypesSupported, "pairwise") {
		return fmt.Errorf("%w: expected public or pairwise subject type", ErrUnsupported)
	}
	// OIDC 要求 OP 支持 RS256，但只签发 ES256 的部署同样常见，
	// 因此只要求至少声明一种本 SDK 能验签的算法。实际验签时仍需单独检查令牌的算法和签名。
	if !slices.Contains(m.IDTokenSigningAlgValuesSupported, "RS256") &&
		!slices.Contains(m.IDTokenSigningAlgValuesSupported, "ES256") {
		return fmt.Errorf("%w: missing RS256 or ES256 signing capability", ErrUnsupported)
	}
	if m.ScopesSupported != nil && !slices.Contains(m.ScopesSupported, "openid") {
		return fmt.Errorf("%w: missing openid scope", ErrUnsupported)
	}
	return nil
}
