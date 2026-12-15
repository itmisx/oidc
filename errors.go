// Package oidc 定义 OpenID Connect 身份提供方和依赖方共用的协议类型、校验规则与错误。
package oidc

import "errors"

// SDK 本地错误和协议错误均可通过 errors.Is 判断。使用 %w 包装时仍保留错误类别。
var (
	ErrInvalidRequest  = errors.New("oidc: invalid request")
	ErrInvalidClient   = errors.New("oidc: invalid client")
	ErrInvalidGrant    = errors.New("oidc: invalid grant")
	ErrInvalidToken    = errors.New("oidc: invalid token")
	ErrInvalidIDToken  = errors.New("oidc: invalid ID token")
	ErrInvalidIssuer   = errors.New("oidc: invalid issuer")
	ErrInvalidAudience = errors.New("oidc: invalid audience")
	ErrTokenExpired    = errors.New("oidc: token expired")
	ErrUnsupported     = errors.New("oidc: unsupported operation")
)

// ErrorCode 表示 OAuth 2.0 / OIDC 在回调、JSON 或 Bearer 响应头中传递的错误码。
// 字符串值用于协议传输，业务代码可以直接用 errors.Is(err, oidc.CodeAccessDenied) 判断。
type ErrorCode string

// SDK 按值返回协议错误。提取错误码时使用 var code oidc.ErrorCode 和 errors.As(err, &code)。
var _ error = ErrorCode("")

const (
	// 授权端点和令牌端点的通用错误。
	CodeInvalidRequest         ErrorCode = "invalid_request"
	CodeInvalidScope           ErrorCode = "invalid_scope"
	CodeUnauthorizedClient     ErrorCode = "unauthorized_client"
	CodeServerError            ErrorCode = "server_error"
	CodeTemporarilyUnavailable ErrorCode = "temporarily_unavailable"

	// 授权回调错误。
	CodeLoginRequired           ErrorCode = "login_required"
	CodeAccessDenied            ErrorCode = "access_denied"
	CodeUnsupportedResponseType ErrorCode = "unsupported_response_type"

	// 令牌兑换错误。
	CodeInvalidClient        ErrorCode = "invalid_client"
	CodeInvalidGrant         ErrorCode = "invalid_grant"
	CodeUnsupportedGrantType ErrorCode = "unsupported_grant_type"

	// 受保护资源通过 WWW-Authenticate 返回的 Bearer 错误。
	CodeInvalidToken      ErrorCode = "invalid_token"
	CodeInsufficientScope ErrorCode = "insufficient_scope"
)

// Error 保留协议原文，便于日志和 HTTP 响应使用相同的错误码。
func (code ErrorCode) Error() string {
	return string(code)
}

// Unwrap 保留已有 SDK 错误分类。多个协议码可以属于同一类，调用方仍能判断具体错误码。
func (code ErrorCode) Unwrap() error {
	switch code {
	case CodeInvalidRequest, CodeInvalidScope:
		return ErrInvalidRequest
	case CodeInvalidClient, CodeUnauthorizedClient:
		return ErrInvalidClient
	case CodeInvalidGrant:
		return ErrInvalidGrant
	case CodeInvalidToken:
		return ErrInvalidToken
	case CodeUnsupportedGrantType, CodeUnsupportedResponseType, CodeInsufficientScope:
		return ErrUnsupported
	default:
		// 第三方 OP 的扩展错误码也保留原值，避免误判为某个本地错误。
		return nil
	}
}
