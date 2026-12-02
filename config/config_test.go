package config

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateSecurity(t *testing.T) {
	defer ResetForTest(nil)

	ResetForTest(&Config{AdminPassword: "admin", JWTSecret: "0123456789abcdef0123456789abcdef"})
	if err := ValidateSecurity(); err == nil {
		t.Fatalf("expected weak admin password rejected")
	}

	ResetForTest(&Config{AdminPassword: "shortpw", JWTSecret: "0123456789abcdef0123456789abcdef"})
	if err := ValidateSecurity(); err == nil {
		t.Fatalf("expected <8 char password rejected")
	}

	ResetForTest(&Config{AdminPassword: "strong-password-123", JWTSecret: "too-short"})
	if err := ValidateSecurity(); err == nil {
		t.Fatalf("expected short JWT secret rejected")
	}

	ResetForTest(&Config{AdminPassword: "strong-password-123", JWTSecret: "0123456789abcdef0123456789abcdef"})
	if err := ValidateSecurity(); err != nil {
		t.Fatalf("expected valid security config accepted: %v", err)
	}
}

func TestNetguardPolicyIntegration(t *testing.T) {
	defer ResetForTest(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	ResetForTest(&Config{
		InferenceBaseURL: "https://opencode.ai/inference",
		GoBaseURL:        "https://opencode.ai/inference/go",
		ZenBaseURL:       "https://opencode.ai/inference",
		OllamaBaseURL:    "https://ollama.com",
	})
	p := Get().NetguardPolicy()
	if _, err := p.ValidateUpstreamURL("https://opencode.ai/inference/go/openai/v1/chat/completions"); err != nil {
		t.Fatalf("expected official OpenCode endpoint allowed: %v", err)
	}
	if _, err := p.ValidateUpstreamURL(srv.URL); err == nil {
		t.Fatalf("expected private loopback blocked without ALLOW_PRIVATE_UPSTREAM_HOSTS")
	}

	ResetForTest(&Config{
		GoBaseURL:                 "https://opencode.ai/inference/go",
		OllamaBaseURL:             srv.URL,
		AllowPrivateUpstreamHosts: "127.0.0.1",
	})
	p = Get().NetguardPolicy()
	if _, err := p.ValidateUpstreamURL(srv.URL); err != nil {
		t.Fatalf("expected explicitly exempted private Ollama endpoint allowed: %v", err)
	}
}
