package rp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/itmisx/oidc"
)

// Discover 单独获取服务发现文档。需要复用结果或自定义 HTTP 客户端时使用 NewClient。
func Discover(ctx context.Context, issuer string) (*oidc.ProviderMetadata, error) {
	return discover(ctx, issuer, nil)
}

func discover(ctx context.Context, issuer string, httpClient *http.Client) (*oidc.ProviderMetadata, error) {
	if _, err := oidc.ParseIssuer(issuer); err != nil {
		return nil, err
	}

	// 只在拼接地址时去掉尾部斜杠，校验时保留 Issuer 原文。
	discoveryURL := strings.TrimSuffix(issuer, "/") + oidc.DiscoverySuffix
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: create discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: request discovery metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: discovery endpoint returned HTTP %d", resp.StatusCode)
	}

	// 限制读取大小，避免异常响应耗尽内存。Unmarshal 同时检查文档末尾的多余数据。
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("oidc: read discovery metadata: %w", err)
	}
	if len(body) > maxSize {
		return nil, fmt.Errorf("%w: discovery document exceeds 1 MiB", oidc.ErrInvalidRequest)
	}
	var metadata oidc.ProviderMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("oidc: decode discovery metadata: %w", err)
	}
	if err := metadata.Validate(issuer); err != nil {
		return nil, err
	}
	return &metadata, nil
}
