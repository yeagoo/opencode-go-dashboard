// Package netguard enforces SSRF protections for outbound upstream and proxy connections.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Policy governs allowed hosts and private network exemptions for outbound requests.
type Policy struct {
	AllowedHosts           []string // exact ("opencode.ai") or wildcard ("*.opencode.ai")
	AllowPrivateHosts      []string // explicit hosts exempted from private/loopback IP blocking
	AllowInsecureHTTP      bool     // only set true in controlled local/dev environments
	AllowPrivateProxyHosts bool     // explicit escape hatch for internal corporate proxies
}

var (
	defaultMu     sync.RWMutex
	defaultPolicy = DefaultPolicy()
)

// DefaultPolicy permits official OpenCode and Ollama endpoints over HTTPS only.
func DefaultPolicy() Policy {
	return Policy{
		AllowedHosts: []string{
			"opencode.ai",
			"*.opencode.ai",
			"ollama.com",
			"*.ollama.com",
		},
	}
}

// SetDefaultPolicy installs the process-wide outbound network guard policy.
func SetDefaultPolicy(p Policy) {
	defaultMu.Lock()
	defaultPolicy = p
	defaultMu.Unlock()
}

// Default returns a copy of the current process-wide policy.
func Default() Policy {
	defaultMu.RLock()
	p := defaultPolicy
	defaultMu.RUnlock()
	return p
}

// ValidateUpstreamURL validates an upstream base or target URL against allowlists and schemes.
func (p Policy) ValidateUpstreamURL(raw string) (*url.URL, error) {
	u, err := parseStrictURL(raw)
	if err != nil {
		return nil, err
	}
	host := normalizeHost(u.Hostname())
	privateAllowed := hostMatchesAny(host, p.AllowPrivateHosts)

	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !p.AllowInsecureHTTP && !privateAllowed {
			return nil, fmt.Errorf("insecure http scheme blocked for host %q", host)
		}
	default:
		return nil, fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}

	if len(p.AllowedHosts) > 0 && !hostMatchesAny(host, p.AllowedHosts) && !privateAllowed {
		return nil, fmt.Errorf("upstream host %q is not in allowed upstream hosts", host)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) && !privateAllowed {
			return nil, fmt.Errorf("upstream IP %s is blocked by SSRF policy", ip)
		}
	} else if !privateAllowed && isObviousLocalHost(host) {
		return nil, fmt.Errorf("upstream local host %q is blocked by SSRF policy", host)
	}
	return u, nil
}

// ValidateProxyURL validates an optional outbound HTTP/HTTPS proxy URL.
func (p Policy) ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := parseStrictURL(raw)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (only http/https)", u.Scheme)
	}
	host := normalizeHost(u.Hostname())
	privateAllowed := p.AllowPrivateProxyHosts || hostMatchesAny(host, p.AllowPrivateHosts)
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) && !privateAllowed {
			return nil, fmt.Errorf("proxy IP %s is blocked by SSRF policy", ip)
		}
	} else if !privateAllowed && isObviousLocalHost(host) {
		return nil, fmt.Errorf("proxy local host %q is blocked by SSRF policy", host)
	}
	return u, nil
}

// DialContext returns a DialContext function that validates resolved IPs at connect time
// to eliminate DNS rebinding risks.
func (p Policy) DialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		normHost := normalizeHost(host)
		privateAllowed := hostMatchesAny(normHost, p.AllowPrivateHosts)

		// If addr host is already a literal IP, verify directly before dialing.
		if ip, err := netip.ParseAddr(normHost); err == nil {
			if IsBlockedIP(ip) && !privateAllowed {
				return nil, fmt.Errorf("connection to blocked IP %s denied by SSRF policy", ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		if !privateAllowed && isObviousLocalHost(normHost) {
			return nil, fmt.Errorf("connection to local host %q denied by SSRF policy", normHost)
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", normHost)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("dns resolution for %q returned no addresses", normHost)
		}

		// Require EVERY resolved IP to pass SSRF check so dual-stack/mixed DNS answers cannot bypass.
		for _, ip := range ips {
			if IsBlockedIP(ip) && !privateAllowed {
				return nil, fmt.Errorf("resolved IP %s for host %q blocked by SSRF policy", ip, normHost)
			}
		}

		// Dial the first validated concrete IP rather than re-resolving hostname.
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = errors.New("dial failed")
		}
		return nil, lastErr
	}
}

// IsBlockedIP returns true if the IP belongs to loopback, private, link-local,
// CGNAT, multicast, or unspecified address space.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func parseStrictURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("url host is required")
	}
	if u.User != nil {
		return nil, errors.New("url userinfo is forbidden")
	}
	return u, nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func isObviousLocalHost(host string) bool {
	return host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal")
}

func hostMatchesAny(host string, patterns []string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, pat := range patterns {
		pat = normalizeHost(pat)
		if pat == "" {
			continue
		}
		if pat == "*" || pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := strings.TrimPrefix(pat, "*") // ".example.com"
			root := strings.TrimPrefix(pat, "*.")  // "example.com"
			if host == root || strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}
