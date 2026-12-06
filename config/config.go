package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/yeagoo/opencode-go-dashboard/internal/netguard"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
)

// Config holds all runtime configuration loaded from environment / defaults.
type Config struct {
	Port            string
	AdminPassword   string
	JWTSecret       string
	DataEncryptionKey string
	TokenPepper     string
	DBPath          string
	UpstreamTimeout int // seconds, 0 = no gateway deadline

	// OpenCode Go / Ollama base URLs (without trailing slash).
	GoBaseURL     string
	OllamaBaseURL string

	ModelMappings    string
	ModelMappingFile string
	GroupMultipliers string
	PassthroughMode  string

	// SSRF, trusted proxies & outbound transport policy
	TrustedProxies            string
	CFAccessTeamDomain        string
	CFAccessAUD               string
	AllowedUpstreamHosts      string
	AllowPrivateUpstreamHosts string
	AllowInsecureUpstreamHTTP bool
	AllowPrivateProxyHosts    bool

	// Background quota & retention
	QuotaSyncIntervalSec int
	UsageRetentionDays   int
	UsageMaxRows         int
	UsageLogQueueSize    int
	AdminLoginRateLimit  int

	// Compliance headers & session routing
	GatewayUA                   string
	InjectMissingUA             bool
	AutoPrefixSessionAffinity   bool
	InjectPrefixOpenCodeSession bool
}

var (
	cfgMu     sync.RWMutex
	cfg       *Config
	cfgLoaded bool
)

// Load reads configuration from environment variables with sensible defaults.
// Safe to call multiple times; the first call wins unless ResetForTest is used.
func Load() *Config {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if cfgLoaded && cfg != nil {
		return cfg
	}
	loadDotEnv()
	goURL := strings.TrimRight(envStr("GO_BASE_URL", "https://opencode.ai/inference/go"), "/")
	// Normalize legacy https://opencode.ai/zen/go default when INFERENCE_BASE_URL is standard.
	if goURL == "https://opencode.ai/zen/go" && envStr("PREFER_LEGACY_ZEN_GO_URL", "") == "" {
		goURL = "https://opencode.ai/inference/go"
	}
	cfg = &Config{
		Port:                      envStr("PORT", "9812"),
		AdminPassword:             envStr("ADMIN_PASSWORD", "admin"),
		JWTSecret:                 envStr("JWT_SECRET", "opencode-go-default-secret-change-me"),
		DataEncryptionKey:         envStr("DATA_ENCRYPTION_KEY", ""),
		TokenPepper:               envStr("TOKEN_PEPPER", ""),
		DBPath:                    envStr("DB_PATH", "./data/opencode-sw.db"),
		UpstreamTimeout:           envInt("UPSTREAM_TIMEOUT", 0),
		GoBaseURL:                 goURL,
		OllamaBaseURL:             strings.TrimRight(envStr("OLLAMA_BASE_URL", "https://ollama.com"), "/"),
		ModelMappings:             envStr("MODEL_MAPPINGS", ""),
		ModelMappingFile:          envStr("MODEL_MAPPING_FILE", ""),
		GroupMultipliers:          envStr("GROUP_MULTIPLIERS", ""),
		PassthroughMode:           envStr("PASSTHROUGH_MODE", "disabled"),
		TrustedProxies:            envStr("TRUSTED_PROXIES", ""),
		CFAccessTeamDomain:        envStr("CF_ACCESS_TEAM_DOMAIN", ""),
		CFAccessAUD:               envStr("CF_ACCESS_AUD", ""),
		AllowedUpstreamHosts:      envStr("ALLOWED_UPSTREAM_HOSTS", ""),
		AllowPrivateUpstreamHosts: envStr("ALLOW_PRIVATE_UPSTREAM_HOSTS", ""),
		AllowInsecureUpstreamHTTP: envBool("ALLOW_INSECURE_UPSTREAM_HTTP", false),
		AllowPrivateProxyHosts:    envBool("ALLOW_PRIVATE_PROXY_HOSTS", false),
		QuotaSyncIntervalSec:      envInt("QUOTA_SYNC_INTERVAL_SEC", 180),
		UsageRetentionDays:        envInt("USAGE_RETENTION_DAYS", 30),
		UsageMaxRows:              envInt("USAGE_MAX_ROWS", 500000),
		UsageLogQueueSize:         envInt("USAGE_LOG_QUEUE_SIZE", 4096),
		AdminLoginRateLimit:       envInt("ADMIN_LOGIN_RATE_LIMIT", 10),
		GatewayUA:                   envStr("GATEWAY_UA", "opencode-go-gateway/2.0"),
		InjectMissingUA:             envBool("INJECT_MISSING_UA", true),
		AutoPrefixSessionAffinity:   envBool("AUTO_PREFIX_SESSION_AFFINITY", false),
		InjectPrefixOpenCodeSession: envBool("INJECT_PREFIX_OPENCODE_SESSION", false),
	}
	cfgLoaded = true
	netguard.SetDefaultPolicy(cfg.NetguardPolicy())
	return cfg
}

// Get returns the active configuration, loading defaults if not loaded yet.
func Get() *Config {
	cfgMu.RLock()
	c := cfg
	cfgMu.RUnlock()
	if c != nil {
		return c
	}
	return Load()
}

// ResetForTest installs a test Config and updates netguard default policy.
func ResetForTest(c *Config) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if c == nil {
		cfg = nil
		cfgLoaded = false
		netguard.SetDefaultPolicy(netguard.DefaultPolicy())
		return
	}
	cp := *c
	cfg = &cp
	cfgLoaded = true
	netguard.SetDefaultPolicy(cfg.NetguardPolicy())
}

// ValidateSecurity verifies startup credentials meet minimum production security requirements.
func ValidateSecurity() error {
	c := Get()
	pw := strings.TrimSpace(c.AdminPassword)
	switch strings.ToLower(pw) {
	case "", "admin", "password", "123456", "12345678", "changeme":
		return fmt.Errorf("insecure configuration: ADMIN_PASSWORD is empty or a known weak default")
	}
	if len(pw) < 8 {
		return fmt.Errorf("insecure configuration: ADMIN_PASSWORD must be at least 8 characters")
	}
	jwt := strings.TrimSpace(c.JWTSecret)
	if jwt == "" || jwt == "opencode-go-default-secret-change-me" {
		return fmt.Errorf("insecure configuration: JWT_SECRET is empty or still the built-in default")
	}
	if len(jwt) < 32 {
		return fmt.Errorf("insecure configuration: JWT_SECRET must be at least 32 bytes (current: %d)", len(jwt))
	}
	teamRaw := strings.TrimSpace(c.CFAccessTeamDomain)
	auds := c.CFAccessAudiences()
	if (teamRaw == "") != (len(auds) == 0) {
		return fmt.Errorf("insecure configuration: CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD must both be set when enabling Cloudflare Access")
	}
	if teamRaw != "" {
		if _, err := security.NormalizeCloudflareTeamDomain(teamRaw); err != nil {
			return fmt.Errorf("insecure configuration: %w", err)
		}
	}
	return nil
}

// NetguardPolicy constructs an outbound SSRF policy from defaults and env overrides.
func (c *Config) NetguardPolicy() netguard.Policy {
	allowed := []string{
		"opencode.ai",
		"*.opencode.ai",
		"ollama.com",
		"*.ollama.com",
	}
	for _, raw := range []string{c.GoBaseURL, c.OllamaBaseURL} {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
			allowed = appendIfMissing(allowed, strings.ToLower(u.Hostname()))
		}
	}
	for _, host := range splitCSV(c.AllowedUpstreamHosts) {
		allowed = appendIfMissing(allowed, host)
	}
	return netguard.Policy{
		AllowedHosts:           allowed,
		AllowPrivateHosts:      splitCSV(c.AllowPrivateUpstreamHosts),
		AllowInsecureHTTP:      c.AllowInsecureUpstreamHTTP,
		AllowPrivateProxyHosts: c.AllowPrivateProxyHosts,
	}
}

// TrustedProxyList returns configured trusted reverse-proxy IPs/CIDRs (empty means trust none).
func (c *Config) TrustedProxyList() []string {
	if c == nil {
		return nil
	}
	return splitCSV(c.TrustedProxies)
}

// CFAccessEnabled reports whether Cloudflare Access JWT verification is configured for /admin.
func (c *Config) CFAccessEnabled() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.CFAccessTeamDomain) != "" && len(c.CFAccessAudiences()) > 0
}

// CFAccessAudiences returns the configured Cloudflare Access AUD tags.
func (c *Config) CFAccessAudiences() []string {
	if c == nil {
		return nil
	}
	return splitCSV(c.CFAccessAUD)
}

// NormalizedCFAccessTeamDomain returns the canonical https://<team> issuer origin.
func (c *Config) NormalizedCFAccessTeamDomain() (string, error) {
	if c == nil {
		return "", nil
	}
	return security.NormalizeCloudflareTeamDomain(c.CFAccessTeamDomain)
}

// DSN returns a modernc.org/sqlite compatible file DSN with WAL, NORMAL sync, busy timeout, and FK enabled.
func (c *Config) DSN() string {
	path := strings.TrimSpace(c.DBPath)
	if path == "" || path == ":memory:" {
		return "file:opencode_mem?mode=memory&cache=shared&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)&_txlock=immediate"
}

// GroupMultiplier returns the billing multiplier for a channel/key group.
func GroupMultiplier(group string) float64 {
	group = strings.TrimSpace(group)
	if group == "" {
		group = "default"
	}
	multipliers := parseGroupMultipliers(Get().GroupMultipliers)
	for _, key := range []string{group, "default"} {
		if v, ok := multipliers[key]; ok && v > 0 {
			return v
		}
	}
	return 1
}

func parseGroupMultipliers(raw string) map[string]float64 {
	out := map[string]float64{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var obj map[string]float64
	if err := json.Unmarshal([]byte(raw), &obj); err == nil {
		for k, v := range obj {
			k = strings.TrimSpace(k)
			if k != "" && v > 0 {
				out[k] = v
			}
		}
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			key, val, ok = strings.Cut(part, ":")
		}
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		n, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if key != "" && err == nil && n > 0 {
			out[key] = n
		}
	}
	return out
}

func appendIfMissing(slice []string, val string) []string {
	val = strings.TrimSpace(strings.ToLower(val))
	if val == "" {
		return slice
	}
	for _, item := range slice {
		if strings.EqualFold(item, val) {
			return slice
		}
	}
	return append(slice, val)
}

func splitCSV(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	}
	return def
}

func loadDotEnv() {
	dotPath := filepath.Join(".env")
	f, err := os.Open(dotPath)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		val = strings.Trim(val, "\"'")
		if key != "" {
			if _, exists := os.LookupEnv(key); !exists {
				_ = os.Setenv(key, val)
			}
		}
	}
}
