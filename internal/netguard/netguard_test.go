package netguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.1",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fd00:ec2::254",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip) {
			t.Fatalf("expected IP %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"104.26.10.233",
		"2606:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestValidateUpstreamURLAndDialer(t *testing.T) {
	p := DefaultPolicy()

	if _, err := p.ValidateUpstreamURL("https://opencode.ai/inference/go/openai/v1"); err != nil {
		t.Fatalf("expected opencode.ai allowed: %v", err)
	}
	if _, err := p.ValidateUpstreamURL("http://opencode.ai/inference"); err == nil {
		t.Fatalf("expected http rejected by default")
	}
	if _, err := p.ValidateUpstreamURL("https://169.254.169.254/latest/meta-data"); err == nil {
		t.Fatalf("expected metadata IP rejected")
	}
	if _, err := p.ValidateUpstreamURL("https://evil.example.com/v1"); err == nil {
		t.Fatalf("expected unapproved domain rejected")
	}
	if _, err := p.ValidateUpstreamURL("https://user:pass@opencode.ai/v1"); err == nil {
		t.Fatalf("expected userinfo rejected")
	}

	// Private exemption for local Ollama test server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Blocked without exemption:
	if _, err := p.ValidateUpstreamURL(srv.URL); err == nil {
		t.Fatalf("expected loopback server blocked by default")
	}
	if _, err := p.DialContext()(context.Background(), "tcp", srv.Listener.Addr().String()); err == nil {
		t.Fatalf("expected loopback dial blocked by default")
	}

	// Allowed with explicit private exemption:
	localPolicy := DefaultPolicy()
	localPolicy.AllowPrivateHosts = []string{"127.0.0.1"}
	if _, err := localPolicy.ValidateUpstreamURL(srv.URL); err != nil {
		t.Fatalf("expected exempted loopback URL allowed: %v", err)
	}
	conn, err := localPolicy.DialContext()(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("expected exempted loopback dial succeeded: %v", err)
	}
	_ = conn.Close()
}
