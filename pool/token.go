package pool

import (
	"strings"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/store"
)

type tokenMeta store.Token

// CreatedToken wraps stored Token metadata with the one-time plaintext secret
// returned strictly upon creation.
type CreatedToken struct {
	*tokenMeta
	Token string `json:"token"`
}

// StoreToken returns the underlying *store.Token metadata pointer.
func (c *CreatedToken) StoreToken() *store.Token {
	if c == nil || c.tokenMeta == nil {
		return nil
	}
	return (*store.Token)(c.tokenMeta)
}

// GenerateToken returns a random gateway token with an sk- prefix.
func GenerateToken() string {
	tok, err := store.GenerateRawToken()
	if err != nil {
		return ""
	}
	return tok
}

// FindToken looks up a gateway token via its HMAC-SHA256 digest in memory.
func FindToken(value string) *store.Token {
	return store.FindTokenByRaw(value)
}

// IsExpired reports whether a token has passed its expiry.
func IsExpired(t *store.Token) bool {
	if t == nil || t.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*t.ExpiresAt)
}

// GroupAllowed reports whether the token may access the requested channel or key group.
// Empty AllowedChannels means all non-restricted channels allowed.
func GroupAllowed(t *store.Token, channelOrGroup string) bool {
	if t == nil {
		return false
	}
	if len(t.AllowedChannels) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(channelOrGroup))
	for _, g := range t.AllowedChannels {
		if strings.ToLower(strings.TrimSpace(g)) == target {
			return true
		}
	}
	return false
}

// ModelAllowed reports whether the token may access modelID (empty = all models allowed).
func ModelAllowed(t *store.Token, modelID string) bool {
	if t == nil {
		return false
	}
	if len(t.AllowedModels) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(modelID))
	for _, m := range t.AllowedModels {
		if strings.ToLower(strings.TrimSpace(m)) == target {
			return true
		}
	}
	return false
}

// AllTokens returns every gateway token metadata row (without plaintext secrets).
func AllTokens() ([]store.Token, error) {
	return store.ListTokens()
}

// TokenOptions holds optional parameters applied during token creation.
type TokenOptions struct {
	MaxRequests        int
	Description        string
	AllowedModels      []string
	AllowPaygFallback  bool
	DailyCostLimitNano *int64
	GroupMultiplierBP  *int64
}

// TokenOption is a functional option for CreateToken.
type TokenOption func(*TokenOptions)

// WithMaxRequests sets the total request cap for the token.
func WithMaxRequests(maxRequests int) TokenOption {
	return func(o *TokenOptions) {
		o.MaxRequests = maxRequests
	}
}

// WithDescription sets a human-readable description for the token.
func WithDescription(desc string) TokenOption {
	return func(o *TokenOptions) {
		o.Description = desc
	}
}

// WithPaygFallback enables or disables automatic fallback from go subscription to zen PAYG.
func WithPaygFallback(allow bool) TokenOption {
	return func(o *TokenOptions) {
		o.AllowPaygFallback = allow
	}
}

// WithAllowedModels restricts the token to a specific allowlist of model IDs.
func WithAllowedModels(models []string) TokenOption {
	return func(o *TokenOptions) {
		o.AllowedModels = append([]string(nil), models...)
	}
}

// WithDailyCostLimitNano sets a UTC daily budget cap in nanodollars.
func WithDailyCostLimitNano(nano int64) TokenOption {
	return func(o *TokenOptions) {
		o.DailyCostLimitNano = &nano
	}
}

// CreateToken inserts a new hashed gateway token and returns the metadata + one-time plaintext secret.
func CreateToken(name, allowedChannelsCSV string, rateLimitRPM int, expiresAt *time.Time, opts ...TokenOption) (*CreatedToken, error) {
	cfgOpts := TokenOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfgOpts)
		}
	}
	var allowedChannels []string
	for _, part := range strings.Split(allowedChannelsCSV, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			allowedChannels = append(allowedChannels, part)
		}
	}
	tok, raw, err := store.CreateToken(store.CreateTokenInput{
		Name:               name,
		Description:        cfgOpts.Description,
		AllowedChannels:    allowedChannels,
		AllowedModels:      cfgOpts.AllowedModels,
		AllowPaygFallback:  cfgOpts.AllowPaygFallback,
		DailyCostLimitNano: cfgOpts.DailyCostLimitNano,
		RateLimitRPM:       rateLimitRPM,
		MaxRequests:        cfgOpts.MaxRequests,
		GroupMultiplierBP:  cfgOpts.GroupMultiplierBP,
		ExpiresAt:          expiresAt,
	})
	if err != nil {
		return nil, err
	}
	return &CreatedToken{tokenMeta: (*tokenMeta)(tok), Token: raw}, nil
}
