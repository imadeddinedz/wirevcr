//go:build !js && !wasm

package platform

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var androidFallbackDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

// FallbackDialContext dials address using dialer, falling back directly to pure-Go
// public resolvers (1.1.1.1:53, 8.8.8.8:53) when address is a default loopback
// resolver stub (127.0.0.1:53 / [::1]:53) or when dialing address fails.
func FallbackDialContext(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}
	if network == "" {
		network = "udp"
	}

	if !isDefaultLoopbackDNS(address) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err == nil {
			return conn, nil
		}
	}

	var lastErr error
	for _, resolverAddr := range androidFallbackDNS {
		conn, err := dialer.DialContext(ctx, network, resolverAddr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return dialer.DialContext(ctx, network, address)
}

func isDefaultLoopbackDNS(address string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil || port != "53" {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ConfigDir returns the WireVCR configuration directory, honoring WIREVCR_CONFIG_DIR.
func ConfigDir() string {
	if v := strings.TrimSpace(os.Getenv("WIREVCR_CONFIG_DIR")); v != "" {
		return v
	}
	if base, err := os.UserConfigDir(); err == nil && strings.TrimSpace(base) != "" {
		return filepath.Join(base, "wirevcr")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".config", "wirevcr")
	}
	return filepath.Join(".", ".wirevcr")
}

// CacheDir returns the WireVCR cache directory, honoring WIREVCR_CACHE_DIR.
func CacheDir() string {
	if v := strings.TrimSpace(os.Getenv("WIREVCR_CACHE_DIR")); v != "" {
		return v
	}
	if base, err := os.UserCacheDir(); err == nil && strings.TrimSpace(base) != "" {
		return filepath.Join(base, "wirevcr")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".cache", "wirevcr")
	}
	return filepath.Join(os.TempDir(), "wirevcr-cache")
}

// HTTPClient returns a configured *http.Client honoring HTTP_PROXY, HTTPS_PROXY, and NO_PROXY.
func HTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   60 * time.Second,
	}
}

type noProxyMatcher struct {
	matchAll bool
	cidrs    []*net.IPNet
	ips      []net.IP
	rules    []noProxyHostRule
}

type noProxyHostRule struct {
	pattern     string
	port        string
	leadingDot  bool
	hasWildcard bool
}

// ParseNoProxy builds an accurate NO_PROXY predicate supporting "*", CIDR blocks,
// exact IP literals, domain suffixes (".example.com", "example.com"), and wildcards
// ("*.example.com", "internal-*.corp"), with optional ":port" restrictions.
func ParseNoProxy(raw string) func(host string) bool {
	if strings.TrimSpace(raw) == "" {
		return func(string) bool { return false }
	}

	var m noProxyMatcher
	for _, part := range strings.Split(raw, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if token == "*" {
			m.matchAll = true
			continue
		}

		// Check CIDR first (IPv4/IPv6 with /mask).
		if strings.Contains(token, "/") {
			if _, ipNet, err := net.ParseCIDR(token); err == nil {
				m.cidrs = append(m.cidrs, ipNet)
				continue
			}
		}

		hostPart, portPart := splitHostAndOptionalPort(token)
		hostPart = strings.ToLower(strings.TrimSuffix(strings.Trim(hostPart, "[]"), "."))
		if hostPart == "" {
			continue
		}

		if ip := net.ParseIP(hostPart); ip != nil && portPart == "" {
			m.ips = append(m.ips, ip)
			continue
		}

		if ip := net.ParseIP(hostPart); ip != nil && portPart != "" {
			m.rules = append(m.rules, noProxyHostRule{
				pattern: ip.String(),
				port:    portPart,
			})
			continue
		}

		leadingDot := strings.HasPrefix(hostPart, ".")
		trimmed := strings.TrimPrefix(hostPart, ".")
		hasWildcard := strings.ContainsAny(trimmed, "*?")
		m.rules = append(m.rules, noProxyHostRule{
			pattern:     trimmed,
			port:        portPart,
			leadingDot:  leadingDot,
			hasWildcard: hasWildcard,
		})
	}

	return func(host string) bool {
		if m.matchAll {
			return strings.TrimSpace(host) != ""
		}
		h, p := splitHostAndOptionalPort(host)
		h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
		if h == "" {
			return false
		}

		if ip := net.ParseIP(h); ip != nil {
			for _, cidr := range m.cidrs {
				if cidr.Contains(ip) {
					return true
				}
			}
			for _, exactIP := range m.ips {
				if exactIP.Equal(ip) {
					return true
				}
			}
			h = ip.String()
		}

		for _, rule := range m.rules {
			if rule.port != "" && rule.port != p {
				continue
			}
			if rule.hasWildcard {
				if matchGlob(rule.pattern, h) {
					return true
				}
				continue
			}
			if h == rule.pattern || strings.HasSuffix(h, "."+rule.pattern) {
				return true
			}
		}
		return false
	}
}

func splitHostAndOptionalPort(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	// Bare IPv6 without brackets and without port.
	if ip := net.ParseIP(s); ip != nil {
		return s, ""
	}
	if strings.HasPrefix(s, "[") {
		if host, port, err := net.SplitHostPort(s); err == nil {
			return host, port
		}
		return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), ""
	}
	if strings.Count(s, ":") == 1 {
		if host, port, err := net.SplitHostPort(s); err == nil {
			return host, port
		}
	}
	return s, ""
}

// matchGlob matches simple '*' and '?' wildcard patterns against s.
func matchGlob(pattern, s string) bool {
	pIdx, sIdx := 0, 0
	starIdx, matchIdx := -1, 0
	for sIdx < len(s) {
		if pIdx < len(pattern) && (pattern[pIdx] == '?' || pattern[pIdx] == s[sIdx]) {
			pIdx++
			sIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
}
