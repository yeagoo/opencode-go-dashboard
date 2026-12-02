package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestHealthAndReadyzEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	if err := store.InitForTest(""); err != nil {
		t.Fatalf("InitForTest: %v", err)
	}

	r := NewRouter(pool.NewPicker())
	for _, path := range []string{"/health", "/healthz", "/readyz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s returned %d, want 200; body=%s", path, w.Code, w.Body.String())
		}
	}

	// When DB is closed, /healthz remains alive (200) while /readyz returns 503.
	_ = store.Close()

	hw := httptest.NewRecorder()
	r.ServeHTTP(hw, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hw.Code != http.StatusOK {
		t.Fatalf("/healthz returned %d when DB closed, want 200", hw.Code)
	}

	rw := httptest.NewRecorder()
	r.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz returned %d when DB closed, want 503; body=%s", rw.Code, rw.Body.String())
	}
}
