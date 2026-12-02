package upstream

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

func TestClientBlocksPrivateSSRFByDefault(t *testing.T) {
	defer func() {
		config.ResetForTest(nil)
		CloseIdleConnections()
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	config.ResetForTest(&config.Config{
		InferenceBaseURL: "https://opencode.ai/inference",
		GoBaseURL:        "https://opencode.ai/inference/go",
		ZenBaseURL:       "https://opencode.ai/inference",
		OllamaBaseURL:    "https://ollama.com",
	})
	CloseIdleConnections()

	if _, err := ValidateUpstreamURL(srv.URL); err == nil {
		t.Fatalf("expected loopback URL rejected by policy")
	}
	client := NewClient()
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatalf("expected HTTP GET to loopback rejected at dial time")
	}

	// Exempt loopback explicitly for local integration tests / local Ollama.
	config.ResetForTest(&config.Config{
		AllowPrivateUpstreamHosts: "127.0.0.1",
	})
	CloseIdleConnections()
	if _, err := ValidateUpstreamURL(srv.URL); err != nil {
		t.Fatalf("expected exempted loopback URL allowed: %v", err)
	}
	resp, err := NewClient().Get(srv.URL)
	if err != nil {
		t.Fatalf("expected exempted loopback request to succeed: %v", err)
	}
	_ = resp.Body.Close()
}
