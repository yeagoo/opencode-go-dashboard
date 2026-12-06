package security

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func generateTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return k
}

func rsaPublicToJWK(kid string, pub *rsa.PublicKey) cfJWK {
	return cfJWK{
		Kid: kid,
		Kty: "RSA",
		Alg: "RS256",
		Use: "sig",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func signCFJWT(t *testing.T, priv *rsa.PrivateKey, kid, iss string, aud []string, email string, exp time.Time) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   iss,
		"aud":   aud,
		"email": email,
		"sub":   "user-1",
		"iat":   exp.Add(-time.Hour).Unix(),
		"exp":   exp.Unix(),
	})
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signed
}

func TestNormalizeCloudflareTeamDomain(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"example-team.cloudflareaccess.com", "https://example-team.cloudflareaccess.com", false},
		{"https://EXAMPLE-TEAM.cloudflareaccess.com/", "https://example-team.cloudflareaccess.com", false},
		{"http://example-team.cloudflareaccess.com", "", true},
		{"https://example-team.cloudflareaccess.com/cdn-cgi/access/certs", "", true},
		{"https://example-team.cloudflareaccess.com?foo=bar", "", true},
		{"localhost", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeCloudflareTeamDomain(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeCloudflareTeamDomain(%q): got err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("NormalizeCloudflareTeamDomain(%q): got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestCloudflareAccessVerifierValidAndRejectedTokens(t *testing.T) {
	priv := generateTestRSAKey(t)
	otherPriv := generateTestRSAKey(t)
	const (
		team = "https://example-team.cloudflareaccess.com"
		aud  = "test-aud-tag-0123456789abcdef"
		kid  = "kid-primary"
	)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cfJWKSResponse{
			Keys: []cfJWK{rsaPublicToJWK(kid, &priv.PublicKey)},
		})
	}))
	defer jwksSrv.Close()

	now := time.Now().UTC()
	v, err := NewCloudflareAccessVerifier(CloudflareAccessConfig{
		TeamDomain: "example-team.cloudflareaccess.com",
		Audiences:  []string{"other-aud", aud},
		CertsURL:   jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCloudflareAccessVerifier: %v", err)
	}

	validTok := signCFJWT(t, priv, kid, team, []string{aud}, "admin@example.com", now.Add(time.Hour))

	// Valid via Cf-Access-Jwt-Assertion header
	req := httptest.NewRequest(http.MethodGet, "/admin/", nil)
	req.Header.Set("Cf-Access-Jwt-Assertion", validTok)
	id, err := v.VerifyRequest(context.Background(), req)
	if err != nil || id != "admin@example.com" {
		t.Fatalf("expected valid header accepted, got id=%q err=%v", id, err)
	}

	// Valid via CF_Authorization cookie fallback
	cookieReq := httptest.NewRequest(http.MethodGet, "/admin/", nil)
	cookieReq.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: validTok})
	if id, err := v.VerifyRequest(context.Background(), cookieReq); err != nil || id != "admin@example.com" {
		t.Fatalf("expected valid cookie accepted, got id=%q err=%v", id, err)
	}

	// Missing token rejected
	if _, err := v.VerifyRequest(context.Background(), httptest.NewRequest(http.MethodGet, "/admin/", nil)); err == nil {
		t.Fatal("expected missing token rejected")
	}

	// Wrong signature rejected
	badSig := signCFJWT(t, otherPriv, kid, team, []string{aud}, "admin@example.com", now.Add(time.Hour))
	if _, err := v.VerifyToken(context.Background(), badSig); err == nil {
		t.Fatal("expected wrong signature rejected")
	}

	// Wrong audience rejected
	badAud := signCFJWT(t, priv, kid, team, []string{"wrong-aud"}, "admin@example.com", now.Add(time.Hour))
	if _, err := v.VerifyToken(context.Background(), badAud); err == nil {
		t.Fatal("expected wrong aud rejected")
	}

	// Wrong issuer rejected
	badIss := signCFJWT(t, priv, kid, "https://attacker.cloudflareaccess.com", []string{aud}, "admin@example.com", now.Add(time.Hour))
	if _, err := v.VerifyToken(context.Background(), badIss); err == nil {
		t.Fatal("expected wrong issuer rejected")
	}

	// Expired token rejected
	expired := signCFJWT(t, priv, kid, team, []string{aud}, "admin@example.com", now.Add(-2*time.Minute))
	if _, err := v.VerifyToken(context.Background(), expired); err == nil {
		t.Fatal("expected expired token rejected")
	}

	// HS256 algorithm confusion rejected
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": team,
		"aud": []string{aud},
		"exp": now.Add(time.Hour).Unix(),
	})
	hsTok.Header["kid"] = kid
	hsSigned, _ := hsTok.SignedString([]byte("secret"))
	if _, err := v.VerifyToken(context.Background(), hsSigned); err == nil {
		t.Fatal("expected HS256 token rejected")
	}
}

func TestCloudflareAccessVerifierKeyRotationCooldownAndStaleFallback(t *testing.T) {
	key1 := generateTestRSAKey(t)
	key2 := generateTestRSAKey(t)
	const (
		team = "https://example-team.cloudflareaccess.com"
		aud  = "aud-tag-1"
	)

	var (
		publishKey2 atomic.Bool
		failCerts   atomic.Bool
		fetchCount  atomic.Int32
	)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		if failCerts.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		keys := []cfJWK{rsaPublicToJWK("kid-1", &key1.PublicKey)}
		if publishKey2.Load() {
			keys = append(keys, rsaPublicToJWK("kid-2", &key2.PublicKey))
		}
		_ = json.NewEncoder(w).Encode(cfJWKSResponse{Keys: keys})
	}))
	defer jwksSrv.Close()

	now := time.Now().UTC()
	v, err := NewCloudflareAccessVerifier(CloudflareAccessConfig{
		TeamDomain:      team,
		Audiences:       []string{aud},
		CertsURL:        jwksSrv.URL,
		HTTPClient:      jwksSrv.Client(),
		CacheTTL:        time.Hour,
		RefreshCooldown: 30 * time.Second,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCloudflareAccessVerifier: %v", err)
	}

	tok1 := signCFJWT(t, key1, "kid-1", team, []string{aud}, "ops@example.com", now.Add(3*time.Hour))
	if _, err := v.VerifyToken(context.Background(), tok1); err != nil {
		t.Fatalf("initial kid-1 verify failed: %v", err)
	}
	if fetchCount.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", fetchCount.Load())
	}

	// Unknown kid inside refresh cooldown must NOT trigger extra fetches.
	tok2 := signCFJWT(t, key2, "kid-2", team, []string{aud}, "ops@example.com", now.Add(3*time.Hour))
	if _, err := v.VerifyToken(context.Background(), tok2); err == nil {
		t.Fatal("expected unknown kid-2 rejected before rotation")
	}
	if fetchCount.Load() != 1 {
		t.Fatalf("expected cooldown to block immediate refresh, got %d fetches", fetchCount.Load())
	}

	// After cooldown + key rotation, kid-2 triggers one refresh and succeeds.
	publishKey2.Store(true)
	now = now.Add(31 * time.Second)
	if _, err := v.VerifyToken(context.Background(), tok2); err != nil {
		t.Fatalf("expected rotated kid-2 accepted after refresh: %v", err)
	}
	if fetchCount.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation, got %d", fetchCount.Load())
	}

	// After TTL expiry, transient certs failure falls back to previously cached valid key
	// within MaxStaleAge and enforces RefreshCooldown so repeated requests do not hammer JWKS.
	failCerts.Store(true)
	now = now.Add(2 * time.Hour)
	if _, err := v.VerifyToken(context.Background(), tok2); err != nil {
		t.Fatalf("expected stale cached key fallback during transient certs outage: %v", err)
	}
	if fetchCount.Load() != 3 {
		t.Fatalf("expected 3 JWKS fetches after TTL expiry attempt, got %d", fetchCount.Load())
	}

	// Second request inside RefreshCooldown during outage must reuse stale key without re-fetching.
	now = now.Add(5 * time.Second)
	if _, err := v.VerifyToken(context.Background(), tok2); err != nil {
		t.Fatalf("expected stale cached key fallback during cooldown: %v", err)
	}
	if fetchCount.Load() != 3 {
		t.Fatalf("expected failure cooldown to suppress repeated JWKS fetch, got %d fetches", fetchCount.Load())
	}

	// Beyond MaxStaleAge (default 24h past expiresAt), verifier MUST fail closed.
	tok2Long := signCFJWT(t, key2, "kid-2", team, []string{aud}, "ops@example.com", now.Add(48*time.Hour))
	now = now.Add(25 * time.Hour)
	if _, err := v.VerifyToken(context.Background(), tok2Long); err == nil {
		t.Fatal("expected stale key past MaxStaleAge to fail closed")
	}
}

func TestCloudflareAccessVerifierCallerCancelDoesNotPoisonJWKS(t *testing.T) {
	key1 := generateTestRSAKey(t)
	const (
		team = "https://example-team.cloudflareaccess.com"
		aud  = "aud-tag-cancel"
	)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cfJWKSResponse{
			Keys: []cfJWK{rsaPublicToJWK("kid-1", &key1.PublicKey)},
		})
	}))
	defer jwksSrv.Close()

	now := time.Now().UTC()
	v, err := NewCloudflareAccessVerifier(CloudflareAccessConfig{
		TeamDomain:      team,
		Audiences:       []string{aud},
		CertsURL:        jwksSrv.URL,
		HTTPClient:      jwksSrv.Client(),
		CacheTTL:        time.Hour,
		RefreshCooldown: 30 * time.Second,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCloudflareAccessVerifier: %v", err)
	}

	// Unauthenticated caller with an already-canceled context and unknown kid triggers refresh,
	// which must succeed independently of caller cancellation and populate valid keys.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	bogusTok := signCFJWT(t, key1, "kid-bogus", team, []string{aud}, "attacker@example.com", now.Add(time.Hour))
	if _, err := v.VerifyToken(canceledCtx, bogusTok); err == nil {
		t.Fatal("expected bogus kid rejected")
	}

	// Legitimate token with kid-1 must verify immediately using the populated cache (no failure cooldown).
	validTok := signCFJWT(t, key1, "kid-1", team, []string{aud}, "ops@example.com", now.Add(time.Hour))
	if id, err := v.VerifyToken(context.Background(), validTok); err != nil || id != "ops@example.com" {
		t.Fatalf("expected valid token accepted after canceled caller probe, got id=%q err=%v", id, err)
	}
}

func TestParseRSAPublicKeyFromJWKRejectsWeakModulusAndHugeExponent(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024-bit rsa key: %v", err)
	}
	weakJWK := rsaPublicToJWK("weak", &weakKey.PublicKey)
	if _, err := parseRSAPublicKeyFromJWK(weakJWK.N, weakJWK.E); err == nil {
		t.Fatal("expected 1024-bit RSA key rejected")
	}

	strongKey := generateTestRSAKey(t)
	strongJWK := rsaPublicToJWK("strong", &strongKey.PublicKey)
	// Exponent >= 2^31 (odd, 5 bytes) must be rejected to prevent 32-bit int truncation.
	hugeExp := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x00, 0x00, 0x01})
	if _, err := parseRSAPublicKeyFromJWK(strongJWK.N, hugeExp); err == nil {
		t.Fatal("expected >31-bit RSA exponent rejected")
	}
}
