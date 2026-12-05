package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/yeagoo/opencode-go-dashboard/api"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/web"
)

func TestCFAccessProtectsAdminAndLeavesPublicAPIsUntouched(t *testing.T) {
	setupAdminTestEnv(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const (
		team = "https://example-team.cloudflareaccess.com"
		aud  = "test-aud-tag-0123456789abcdef"
		kid  = "cf-test-kid"
	)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kid": kid,
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	verifier, err := security.NewCloudflareAccessVerifier(security.CloudflareAccessConfig{
		TeamDomain: "example-team.cloudflareaccess.com",
		Audiences:  []string{aud},
		CertsURL:   jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCloudflareAccessVerifier: %v", err)
	}

	picker := pool.NewPicker()
	root := api.NewRouter(picker)
	MountAdminApp(root, picker, web.AdminHandler(), CFAccessMiddleware(verifier))

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   team,
		"aud":   []string{aud},
		"email": "owner@example.com",
		"iat":   time.Now().Add(-time.Minute).Unix(),
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = kid
	validCFJWT, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign cf jwt: %v", err)
	}

	// 1. Direct-origin bypass without Cf-Access-Jwt-Assertion MUST be rejected with 403 on all /admin paths.
	for _, tc := range []struct {
		method string
		path   string
		body   string
		bearer string
	}{
		{http.MethodGet, "/admin", "", ""},
		{http.MethodGet, "/admin/", "", ""},
		{http.MethodGet, "/admin/js/app.js", "", ""},
		{http.MethodPost, "/admin/login", `{"password":"test-strong-admin-pw"}`, ""},
		{http.MethodGet, "/admin/health", "", signedAdminToken(t)},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		w := httptest.NewRecorder()
		root.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s %s without CF Access JWT: expected 403, got %d body=%s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 2. Valid CF Access JWT unlocks /admin SPA & /admin/login, while keeping admin JWT double-layer auth on /admin/health.
	for _, path := range []string{"/admin", "/admin/", "/admin/js/app.js"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cf-Access-Jwt-Assertion", validCFJWT)
		w := httptest.NewRecorder()
		root.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s with valid CF JWT: expected 200, got %d body=%s", path, w.Code, w.Body.String())
		}
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", bytes.NewBufferString(`{"password":"test-strong-admin-pw"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Cf-Access-Jwt-Assertion", validCFJWT)
	loginW := httptest.NewRecorder()
	root.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusOK {
		t.Fatalf("POST /admin/login with CF JWT + password: expected 200, got %d body=%s", loginW.Code, loginW.Body.String())
	}

	// CF Access alone must NOT bypass admin bearer JWT on /admin/health.
	healthNoAdmin := httptest.NewRequest(http.MethodGet, "/admin/health", nil)
	healthNoAdmin.Header.Set("Cf-Access-Jwt-Assertion", validCFJWT)
	wNoAdmin := httptest.NewRecorder()
	root.ServeHTTP(wNoAdmin, healthNoAdmin)
	if wNoAdmin.Code != http.StatusUnauthorized {
		t.Fatalf("GET /admin/health with CF JWT only: expected 401, got %d body=%s", wNoAdmin.Code, wNoAdmin.Body.String())
	}

	// Both CF Access JWT and admin Bearer JWT succeed.
	healthBoth := httptest.NewRequest(http.MethodGet, "/admin/health", nil)
	healthBoth.Header.Set("Cf-Access-Jwt-Assertion", validCFJWT)
	healthBoth.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	wBoth := httptest.NewRecorder()
	root.ServeHTTP(wBoth, healthBoth)
	if wBoth.Code != http.StatusOK {
		t.Fatalf("GET /admin/health with both JWTs: expected 200, got %d body=%s", wBoth.Code, wBoth.Body.String())
	}

	// 3. Public API routes & health probes MUST remain completely unaffected without CF Access headers.
	for _, path := range []string{"/readyz", "/healthz", "/v1/models"} {
		w := httptest.NewRecorder()
		root.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s without CF JWT: expected 200, got %d body=%s", path, w.Code, w.Body.String())
		}
	}

	chatW := httptest.NewRecorder()
	root.ServeHTTP(chatW, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"deepseek-v4.1-flash","messages":[]}`)))
	if chatW.Code != http.StatusUnauthorized {
		t.Fatalf("POST /v1/chat/completions without CF JWT should hit API auth (401), not CF guard (403); got %d body=%s", chatW.Code, chatW.Body.String())
	}
}
