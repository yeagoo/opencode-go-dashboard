package upstream

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/netguard"
)

var (
	clientCacheMu sync.RWMutex
	clientCache   = make(map[string]*http.Client)
)

// NewClient returns the shared SSRF-hardened *http.Client without a custom proxy.
func NewClient() *http.Client {
	return NewClientForProxy("")
}

// NewClientForProxy returns a cached SSRF-hardened *http.Client for proxyURL.
// Invalid/unsafe proxy URLs fail closed cleanly at dial/validation time.
func NewClientForProxy(proxyURL string) *http.Client {
	key := normaliseProxyKey(proxyURL)

	clientCacheMu.RLock()
	if c, ok := clientCache[key]; ok {
		clientCacheMu.RUnlock()
		return c
	}
	clientCacheMu.RUnlock()

	clientCacheMu.Lock()
	defer clientCacheMu.Unlock()
	if c, ok := clientCache[key]; ok {
		return c
	}
	c := newClientWithProxy(proxyURL)
	clientCache[key] = c
	return c
}

// ValidateUpstreamURL validates an outbound target URL against the active SSRF policy.
func ValidateUpstreamURL(rawURL string) (*url.URL, error) {
	return config.Get().NetguardPolicy().ValidateUpstreamURL(rawURL)
}

// ValidateProxyURL validates an outbound proxy URL against the active SSRF policy.
func ValidateProxyURL(proxyURL string) (*url.URL, error) {
	return config.Get().NetguardPolicy().ValidateProxyURL(proxyURL)
}

// CloseIdleConnections closes idle connections and clears cached clients so
// updated netguard/config policies apply cleanly.
func CloseIdleConnections() {
	clientCacheMu.Lock()
	defer clientCacheMu.Unlock()
	for _, c := range clientCache {
		if t, ok := c.Transport.(*http.Transport); ok {
			t.CloseIdleConnections()
		}
	}
	clientCache = make(map[string]*http.Client)
}

func normaliseProxyKey(proxyURL string) string {
	if proxyURL == "" {
		return "__no_proxy__"
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return proxyURL
	}
	return u.String()
}

func newClientWithProxy(proxyURL string) *http.Client {
	policy := config.Get().NetguardPolicy()
	if _, err := netguard.Default().ValidateProxyURL(proxyURL); proxyURL != "" && err != nil {
		// Force deterministic rejection on use rather than silently bypassing SSRF check.
		return &http.Client{
			Timeout: 0,
			Transport: errorTransport{
				err: err,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	var proxyFunc func(*http.Request) (*url.URL, error)
	if proxyURL != "" {
		proxyFunc = func(r *http.Request) (*url.URL, error) {
			return policy.ValidateProxyURL(proxyURL)
		}
	} else {
		proxyFunc = http.ProxyFromEnvironment
	}

	return &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			Proxy:       proxyFunc,
			DialContext: policy.DialContext(),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			TLSHandshakeTimeout: 15 * time.Second,
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 20,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type errorTransport struct {
	err error
}

func (e errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

// Timeout returns the configured upstream timeout for non-streaming request
// context deadlines. A non-positive value disables the gateway deadline.
func Timeout() time.Duration {
	cfg := config.Get()
	return time.Duration(cfg.UpstreamTimeout) * time.Second
}
