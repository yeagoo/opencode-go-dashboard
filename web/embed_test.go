package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminHandlerDisablesStaticAssetCaching(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/admin/js/app.js?v=test", nil)
	rec := httptest.NewRecorder()

	AdminHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "application/javascript") {
		t.Fatalf("Content-Type = %q, want javascript", got)
	}
	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Surrogate-Control"); got != "no-store" {
		t.Fatalf("Surrogate-Control = %q, want no-store", got)
	}
}

func TestAdminHandlerDisablesFallbackCaching(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/admin/usage", nil)
	rec := httptest.NewRecorder()

	AdminHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "text/html") {
		t.Fatalf("Content-Type = %q, want html", got)
	}
	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestAdminVendoredAssetsLocalAndCDNFree(t *testing.T) {
	for _, assetPath := range []string{
		"/admin/vendor/vue.global.prod.js",
		"/admin/vendor/chart.umd.min.js",
	} {
		req := httptest.NewRequest(http.MethodGet, assetPath, nil)
		rec := httptest.NewRecorder()
		AdminHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() < 10000 {
			t.Fatalf("vendored asset %s failed: status=%d len=%d", assetPath, rec.Code, rec.Body.Len())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/javascript") {
			t.Fatalf("vendored asset %s wrong content-type: %q", assetPath, ct)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/", nil)
	rec := httptest.NewRecorder()
	AdminHandler().ServeHTTP(rec, req)
	html := rec.Body.String()
	if strings.Contains(html, "unpkg.com") || strings.Contains(html, "cdn.jsdelivr.net") {
		t.Fatal("admin.html still references external CDN instead of vendored local assets")
	}
}
