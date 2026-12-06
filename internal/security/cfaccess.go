package security

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	cfAccessHeaderName        = "Cf-Access-Jwt-Assertion"
	cfAccessCookieName        = "CF_Authorization"
	defaultCFAccessCacheTTL    = time.Hour
	defaultCFAccessRefreshGap  = 30 * time.Second
	defaultCFAccessMaxStaleAge = 24 * time.Hour
	defaultCFAccessTimeout     = 10 * time.Second
	maxCFAccessJWKSBytes      = 1 << 20 // 1 MiB
	cfAccessClockLeeway       = 30 * time.Second
)

var (
	ErrCFAccessTokenMissing = errors.New("missing cloudflare access jwt")
	ErrCFAccessTokenInvalid = errors.New("invalid cloudflare access jwt")
	ErrCFAccessUnknownKey   = errors.New("unknown cloudflare access signing key")
)

// CloudflareAccessConfig configures RS256 JWT validation for Cloudflare Access.
type CloudflareAccessConfig struct {
	TeamDomain      string
	Audiences       []string
	CertsURL        string
	HTTPClient      *http.Client
	CacheTTL        time.Duration
	RefreshCooldown time.Duration
	MaxStaleAge     time.Duration
	Now             func() time.Time
}

// CloudflareAccessVerifier verifies Cloudflare Access RS256 JWT assertions
// against the team's JWKS endpoint with bounded caching and key-rotation refresh.
type CloudflareAccessVerifier struct {
	teamDomain      string
	certsURL        string
	audiences       []string
	client          *http.Client
	cacheTTL        time.Duration
	refreshCooldown time.Duration
	maxStaleAge     time.Duration
	nowFn           func() time.Time

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	expiresAt   time.Time
	lastFetch   time.Time
	lastFailAt  time.Time
	lastFailErr error

	refreshMu sync.Mutex
}

// NormalizeCloudflareTeamDomain canonicalizes a Cloudflare Access team domain
// into an https://<host> issuer origin without trailing slash, path, or query.
func NormalizeCloudflareTeamDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	s = strings.TrimRight(s, "/")
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid CF_ACCESS_TEAM_DOMAIN %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("CF_ACCESS_TEAM_DOMAIN must use https scheme: %q", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("CF_ACCESS_TEAM_DOMAIN must be an origin host without path or query: %q", raw)
	}
	host := strings.ToLower(strings.TrimSpace(u.Host))
	if host == "" || u.Hostname() == "" || !strings.Contains(u.Hostname(), ".") {
		return "", fmt.Errorf("CF_ACCESS_TEAM_DOMAIN must include a valid hostname: %q", raw)
	}
	return "https://" + host, nil
}

// NewCloudflareAccessVerifier creates a verifier from the supplied configuration.
func NewCloudflareAccessVerifier(cfg CloudflareAccessConfig) (*CloudflareAccessVerifier, error) {
	teamDomain, err := NormalizeCloudflareTeamDomain(cfg.TeamDomain)
	if err != nil {
		return nil, err
	}
	if teamDomain == "" {
		return nil, fmt.Errorf("CF_ACCESS_TEAM_DOMAIN is required")
	}

	auds := make([]string, 0, len(cfg.Audiences))
	seen := make(map[string]bool, len(cfg.Audiences))
	for _, a := range cfg.Audiences {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		auds = append(auds, a)
	}
	if len(auds) == 0 {
		return nil, fmt.Errorf("at least one CF_ACCESS_AUD value is required")
	}

	certsURL := strings.TrimSpace(cfg.CertsURL)
	if certsURL == "" {
		certsURL = teamDomain + "/cdn-cgi/access/certs"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultCFAccessTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCFAccessCacheTTL
	}
	refreshCooldown := cfg.RefreshCooldown
	if refreshCooldown <= 0 {
		refreshCooldown = defaultCFAccessRefreshGap
	}
	maxStaleAge := cfg.MaxStaleAge
	if maxStaleAge <= 0 {
		maxStaleAge = defaultCFAccessMaxStaleAge
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &CloudflareAccessVerifier{
		teamDomain:      teamDomain,
		certsURL:        certsURL,
		audiences:       auds,
		client:          client,
		cacheTTL:        cacheTTL,
		refreshCooldown: refreshCooldown,
		maxStaleAge:     maxStaleAge,
		nowFn:           nowFn,
		keys:            map[string]*rsa.PublicKey{},
	}, nil
}

// ExtractCloudflareAccessToken returns the JWT from Cf-Access-Jwt-Assertion header
// or falls back to the CF_Authorization cookie.
func ExtractCloudflareAccessToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if h := strings.TrimSpace(r.Header.Get(cfAccessHeaderName)); h != "" {
		return h
	}
	if c, err := r.Cookie(cfAccessCookieName); err == nil {
		if v := strings.TrimSpace(c.Value); v != "" {
			return v
		}
	}
	return ""
}

// VerifyRequest extracts and verifies the Cloudflare Access JWT on r, returning
// the authenticated email (or subject) claim when present.
func (v *CloudflareAccessVerifier) VerifyRequest(ctx context.Context, r *http.Request) (string, error) {
	raw := ExtractCloudflareAccessToken(r)
	if raw == "" {
		return "", ErrCFAccessTokenMissing
	}
	return v.VerifyToken(ctx, raw)
}

// VerifyToken validates rawToken's RS256 signature, expiration, issuer, and audience.
func (v *CloudflareAccessVerifier) VerifyToken(ctx context.Context, rawToken string) (string, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return "", ErrCFAccessTokenMissing
	}

	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(tok *jwt.Token) (any, error) {
			kid, _ := tok.Header["kid"].(string)
			kid = strings.TrimSpace(kid)
			if kid == "" {
				return nil, fmt.Errorf("%w: missing kid header", ErrCFAccessTokenInvalid)
			}
			return v.lookupKey(ctx, kid)
		},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(v.teamDomain),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(cfAccessClockLeeway),
		jwt.WithTimeFunc(v.nowFn),
	)
	if err != nil || parsed == nil || !parsed.Valid {
		if err == nil {
			err = ErrCFAccessTokenInvalid
		}
		return "", fmt.Errorf("%w: %v", ErrCFAccessTokenInvalid, err)
	}

	audClaim, err := claims.GetAudience()
	if err != nil || !v.matchesAudience(audClaim) {
		return "", fmt.Errorf("%w: audience mismatch", ErrCFAccessTokenInvalid)
	}

	if email, _ := claims["email"].(string); strings.TrimSpace(email) != "" {
		return strings.TrimSpace(email), nil
	}
	if sub, err := claims.GetSubject(); err == nil && strings.TrimSpace(sub) != "" {
		return strings.TrimSpace(sub), nil
	}
	return "cloudflare-access", nil
}

func (v *CloudflareAccessVerifier) matchesAudience(claim jwt.ClaimStrings) bool {
	for _, got := range claim {
		for _, want := range v.audiences {
			if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
				return true
			}
		}
	}
	return false
}

func (v *CloudflareAccessVerifier) lookupKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := v.nowFn()

	v.mu.RLock()
	cached := v.keys[kid]
	fresh := now.Before(v.expiresAt)
	v.mu.RUnlock()

	if cached != nil && fresh {
		return cached, nil
	}

	// Single-flight JWKS refresh for expired caches or key rotations.
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now = v.nowFn()
	v.mu.RLock()
	cached = v.keys[kid]
	expiresAt := v.expiresAt
	fresh = now.Before(expiresAt)
	lastFetch := v.lastFetch
	lastFailAt := v.lastFailAt
	lastFailErr := v.lastFailErr
	v.mu.RUnlock()

	if cached != nil && fresh {
		return cached, nil
	}

	staleUsable := cached != nil && !expiresAt.IsZero() && now.Before(expiresAt.Add(v.maxStaleAge))

	// Rate-limit refreshes triggered by unknown kid values or ongoing JWKS outages
	// so every request does not serialize into a blocking HTTP timeout.
	if fresh {
		if (!lastFetch.IsZero() && now.Sub(lastFetch) < v.refreshCooldown) ||
			(!lastFailAt.IsZero() && now.Sub(lastFailAt) < v.refreshCooldown) {
			return nil, fmt.Errorf("%w: %s", ErrCFAccessUnknownKey, kid)
		}
	} else if !lastFailAt.IsZero() && now.Sub(lastFailAt) < v.refreshCooldown {
		if staleUsable {
			return cached, nil
		}
		if lastFailErr != nil {
			return nil, lastFailErr
		}
		return nil, fmt.Errorf("%w: %s", ErrCFAccessUnknownKey, kid)
	}

	nextKeys, err := v.fetchJWKS(ctx)
	if err != nil {
		v.mu.Lock()
		v.lastFailAt = now
		v.lastFailErr = err
		v.mu.Unlock()
		// Fall back to previously cached key only within the bounded max stale window.
		if staleUsable {
			return cached, nil
		}
		return nil, err
	}

	v.mu.Lock()
	v.keys = nextKeys
	v.lastFetch = now
	v.lastFailAt = time.Time{}
	v.lastFailErr = nil
	v.expiresAt = now.Add(v.cacheTTL)
	pub := v.keys[kid]
	v.mu.Unlock()

	if pub == nil {
		return nil, fmt.Errorf("%w: %s", ErrCFAccessUnknownKey, kid)
	}
	return pub, nil
}

type cfJWKSResponse struct {
	Keys []cfJWK `json:"keys"`
}

type cfJWK struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *CloudflareAccessVerifier) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	// Detach from caller cancellation so an unauthenticated client disconnecting
	// mid-refresh cannot poison the shared JWKS failure cooldown window.
	if ctx == nil {
		ctx = context.Background()
	}
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCFAccessTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build cf access certs request: %w", err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch cf access certs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch cf access certs returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCFAccessJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read cf access certs: %w", err)
	}
	if int64(len(body)) > maxCFAccessJWKSBytes {
		return nil, fmt.Errorf("cf access certs response exceeded %d bytes", maxCFAccessJWKSBytes)
	}

	var doc cfJWKSResponse
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode cf access certs: %w", err)
	}

	out := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" || !strings.EqualFold(k.Kty, "RSA") {
			continue
		}
		if k.Use != "" && !strings.EqualFold(k.Use, "sig") {
			continue
		}
		if k.Alg != "" && !strings.EqualFold(k.Alg, "RS256") {
			continue
		}
		pub, err := parseRSAPublicKeyFromJWK(k.N, k.E)
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("cf access certs response contained no usable RS256 keys")
	}
	return out, nil
}

func parseRSAPublicKeyFromJWK(nRaw, eRaw string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(nRaw))
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("invalid jwk modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(eRaw))
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, fmt.Errorf("invalid jwk exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < 2048 {
		return nil, fmt.Errorf("rsa modulus too short: %d bits", n.BitLen())
	}
	eVal := new(big.Int).SetBytes(eBytes)
	if eVal.BitLen() > 31 || !eVal.IsInt64() {
		return nil, fmt.Errorf("rsa exponent overflow")
	}
	e := int(eVal.Int64())
	if e < 3 || e%2 == 0 {
		return nil, fmt.Errorf("invalid rsa exponent %d", e)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}
