package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/internal/security"
)

// Token represents a downstream client gateway token.
// Only an irreversible HMAC-SHA256 digest and masked preview are stored in SQLite.
type Token struct {
	ID                 uint       `json:"id"`
	TokenHMAC          string     `json:"-"`
	TokenPreview       string     `json:"token_preview"`
	Name               string     `json:"name"`
	Description        string     `json:"description"`
	Enabled            bool       `json:"enabled"`
	AllowedChannels    []string   `json:"allowed_channels"`
	AllowedModels      []string   `json:"allowed_models"`
	AllowPaygFallback  bool       `json:"allow_payg_fallback"`
	DailyCostLimitNano *int64     `json:"daily_cost_limit_nano,omitempty"`
	RateLimitRPM       int        `json:"rate_limit"` // keep JSON compatibility with admin UI
	MaxRequests        int        `json:"max_requests"`
	RequestsUsed       int        `json:"requests_used"`
	GroupMultiplierBP  *int64     `json:"group_multiplier_bp,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// CreateTokenInput configures a newly created downstream gateway token.
type CreateTokenInput struct {
	RawToken           string // Optional explicit plaintext (used only in tests); random sk- token generated if empty.
	Name               string
	Description        string
	AllowedChannels    []string
	AllowedModels      []string
	AllowPaygFallback  bool
	DailyCostLimitNano *int64
	RateLimitRPM       int
	MaxRequests        int
	GroupMultiplierBP  *int64
	ExpiresAt          *time.Time
}

// UpdateTokenInput configures mutable fields of an existing token.
type UpdateTokenInput struct {
	Name               *string
	Description        *string
	Enabled            *bool
	AllowedChannels    *[]string
	AllowedModels      *[]string
	AllowPaygFallback  *bool
	DailyCostLimitNano *int64
	ClearDailyCost     bool
	RateLimitRPM       *int
	MaxRequests        *int
	GroupMultiplierBP  *int64
	ClearMultiplierBP  bool
	ExpiresAt          *time.Time
	ClearExpiresAt     bool
}

// GenerateRawToken creates a new random sk- client gateway token.
func GenerateRawToken() (string, error) {
	hexPart, err := security.GenerateRandomHex(20)
	if err != nil {
		return "", err
	}
	return "sk-" + hexPart, nil
}

// CreateToken inserts a hashed token into SQLite and returns both the stored
// metadata row and the one-time plaintext value (never stored in SQLite).
func CreateToken(in CreateTokenInput) (*Token, string, error) {
	raw := strings.TrimSpace(in.RawToken)
	if raw == "" {
		gen, err := GenerateRawToken()
		if err != nil {
			return nil, "", err
		}
		raw = gen
	}
	mac, err := security.HashToken(raw)
	if err != nil {
		return nil, "", err
	}
	preview := security.MaskSecret(raw)
	channels := normalizeStringList(in.AllowedChannels)
	models := normalizeStringList(in.AllowedModels)
	if in.RateLimitRPM < 0 {
		in.RateLimitRPM = 0
	}
	if in.MaxRequests < 0 {
		in.MaxRequests = 0
	}
	if in.DailyCostLimitNano != nil && *in.DailyCostLimitNano < 0 {
		return nil, "", errors.New("daily_cost_limit_nano cannot be negative")
	}
	if in.GroupMultiplierBP != nil && *in.GroupMultiplierBP <= 0 {
		return nil, "", errors.New("group_multiplier_bp must be positive")
	}

	now := time.Now().UTC()
	res, err := getWriteDB().Exec(`
		INSERT INTO tokens (
			token_hmac, token_preview, name, description, enabled,
			allowed_channels_json, allowed_models_json, allow_payg_fallback,
			daily_cost_limit_nano, rate_limit_rpm, max_requests, requests_used,
			group_multiplier_bp, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
		mac, preview, strings.TrimSpace(in.Name), strings.TrimSpace(in.Description),
		mustMarshalStrings(channels), mustMarshalStrings(models), boolToInt(in.AllowPaygFallback),
		nullableInt64(in.DailyCostLimitNano), in.RateLimitRPM, in.MaxRequests,
		nullableInt64(in.GroupMultiplierBP), nullableTime(in.ExpiresAt), now, now,
	)
	if err != nil {
		return nil, "", err
	}
	id64, err := res.LastInsertId()
	if err != nil {
		return nil, "", err
	}
	id := uint(id64)
	setRuntimeTokenRequestsUsed(id, 0)
	_ = ReloadSnapshot()
	tk, err := GetTokenByID(id)
	if err != nil {
		return nil, "", err
	}
	return tk, raw, nil
}

// FindTokenByRaw looks up a downstream gateway token via HMAC-SHA256 in the hot config snapshot.
func FindTokenByRaw(raw string) *Token {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	mac, err := security.HashToken(raw)
	if err != nil {
		return nil
	}
	snap := CurrentSnapshot()
	tk, ok := snap.TokensByHMAC[mac]
	if !ok {
		return nil
	}
	tk.RequestsUsed = getRuntimeTokenRequestsUsed(tk.ID, tk.RequestsUsed)
	return &tk
}

// GetTokenByID returns one token with live requests_used synced.
func GetTokenByID(id uint) (*Token, error) {
	if snap := snapshotPtr.Load(); snap != nil {
		if tk, ok := snap.TokensByID[id]; ok {
			tk.RequestsUsed = getRuntimeTokenRequestsUsed(tk.ID, tk.RequestsUsed)
			return &tk, nil
		}
	}
	row := getReadDB().QueryRow(`
		SELECT id, token_hmac, token_preview, name, description, enabled,
		       allowed_channels_json, allowed_models_json, allow_payg_fallback,
		       daily_cost_limit_nano, rate_limit_rpm, max_requests, requests_used,
		       group_multiplier_bp, expires_at, created_at, updated_at
		FROM tokens WHERE id = ?`, id)
	tk, err := scanTokenRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &tk, nil
}

// ListTokens lists all gateway tokens sorted by id descending.
func ListTokens() ([]Token, error) {
	snap := CurrentSnapshot()
	out := make([]Token, 0, len(snap.TokensByID))
	for _, tk := range snap.TokensByID {
		tk.RequestsUsed = getRuntimeTokenRequestsUsed(tk.ID, tk.RequestsUsed)
		out = append(out, tk)
	}
	// Sort descending by ID
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 && out[j].ID < cur.ID {
			out[j+1] = out[j]
			j--
		}
		out[j+1] = cur
	}
	return out, nil
}

// UpdateToken modifies a token's configuration and publishes a fresh config snapshot.
func UpdateToken(id uint, in UpdateTokenInput) (*Token, error) {
	cur, err := GetTokenByID(id)
	if err != nil {
		return nil, err
	}
	name := cur.Name
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	desc := cur.Description
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	channels := cur.AllowedChannels
	if in.AllowedChannels != nil {
		channels = normalizeStringList(*in.AllowedChannels)
	}
	models := cur.AllowedModels
	if in.AllowedModels != nil {
		models = normalizeStringList(*in.AllowedModels)
	}
	payg := cur.AllowPaygFallback
	if in.AllowPaygFallback != nil {
		payg = *in.AllowPaygFallback
	}
	dailyLimit := cur.DailyCostLimitNano
	if in.ClearDailyCost {
		dailyLimit = nil
	} else if in.DailyCostLimitNano != nil {
		if *in.DailyCostLimitNano < 0 {
			return nil, errors.New("daily_cost_limit_nano cannot be negative")
		}
		v := *in.DailyCostLimitNano
		dailyLimit = &v
	}
	rpm := cur.RateLimitRPM
	if in.RateLimitRPM != nil {
		rpm = *in.RateLimitRPM
		if rpm < 0 {
			rpm = 0
		}
	}
	maxReq := cur.MaxRequests
	if in.MaxRequests != nil {
		maxReq = *in.MaxRequests
		if maxReq < 0 {
			maxReq = 0
		}
	}
	multBP := cur.GroupMultiplierBP
	if in.ClearMultiplierBP {
		multBP = nil
	} else if in.GroupMultiplierBP != nil {
		if *in.GroupMultiplierBP <= 0 {
			return nil, errors.New("group_multiplier_bp must be positive")
		}
		v := *in.GroupMultiplierBP
		multBP = &v
	}
	exp := cur.ExpiresAt
	if in.ClearExpiresAt {
		exp = nil
	} else if in.ExpiresAt != nil {
		v := in.ExpiresAt.UTC()
		exp = &v
	}

	now := time.Now().UTC()
	_, err = getWriteDB().Exec(`
		UPDATE tokens SET
			name = ?, description = ?, enabled = ?,
			allowed_channels_json = ?, allowed_models_json = ?, allow_payg_fallback = ?,
			daily_cost_limit_nano = ?, rate_limit_rpm = ?, max_requests = ?,
			group_multiplier_bp = ?, expires_at = ?, updated_at = ?
		WHERE id = ?`,
		name, desc, boolToInt(enabled),
		mustMarshalStrings(channels), mustMarshalStrings(models), boolToInt(payg),
		nullableInt64(dailyLimit), rpm, maxReq,
		nullableInt64(multBP), nullableTime(exp), now, id,
	)
	if err != nil {
		return nil, err
	}
	_ = ReloadSnapshot()
	return GetTokenByID(id)
}

// DeleteToken permanently deletes a token and refreshes the config snapshot.
func DeleteToken(id uint) error {
	res, err := getWriteDB().Exec(`DELETE FROM tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	runtimeMu.Lock()
	delete(tokenRequestsUsed, id)
	runtimeMu.Unlock()
	return ReloadSnapshot()
}

// TryReserveRequest atomically reserves 1 request slot inside a SQLite transaction
// when max_requests > 0. Unlimited tokens (max_requests <= 0) succeed immediately
// without touching SQLite on the hot path.
func TryReserveRequest(tokenID uint) (bool, error) {
	wdb, err := getWriteDBErr()
	if err != nil {
		return false, err
	}
	if snap := snapshotPtr.Load(); snap != nil {
		if tk, ok := snap.TokensByID[tokenID]; ok && tk.MaxRequests <= 0 {
			if !tk.Enabled {
				return false, nil
			}
			return true, nil
		}
	}

	tx, err := wdb.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var enabled int
	var maxReq, reqUsed int
	if err := tx.QueryRow(`SELECT enabled, max_requests, requests_used FROM tokens WHERE id = ?`, tokenID).Scan(&enabled, &maxReq, &reqUsed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if enabled == 0 {
		return false, nil
	}
	if maxReq <= 0 {
		return true, nil
	}

	now := time.Now().UTC()
	res, err := tx.Exec(`
		UPDATE tokens
		SET requests_used = requests_used + 1, updated_at = ?
		WHERE id = ? AND enabled = 1 AND requests_used < max_requests`,
		now, tokenID,
	)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected == 0 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	setRuntimeTokenRequestsUsed(tokenID, reqUsed+1)
	return true, nil
}

// ReleaseRequest rolls back one reserved slot ONLY when a request fails before
// reaching an upstream attempt (never called for outcome_unknown timeouts).
func ReleaseRequest(tokenID uint) {
	if snap := snapshotPtr.Load(); snap != nil {
		if tk, ok := snap.TokensByID[tokenID]; ok && tk.MaxRequests <= 0 {
			return
		}
	}
	tx, err := getWriteDB().Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	_, err = tx.Exec(`UPDATE tokens SET requests_used = requests_used - 1, updated_at = ? WHERE id = ? AND requests_used > 0`, now, tokenID)
	if err != nil {
		return
	}
	var updated int
	_ = tx.QueryRow(`SELECT requests_used FROM tokens WHERE id = ?`, tokenID).Scan(&updated)
	if err := tx.Commit(); err == nil {
		setRuntimeTokenRequestsUsed(tokenID, updated)
	}
}

// RecordUnlimitedTokenRequest increments requests_used asynchronously/best-effort
// for telemetry counters on unlimited tokens (never blocks hot path).
func IncrementTokenRequestsUsedBestEffort(tokenID uint) {
	if tokenID == 0 {
		return
	}
	now := time.Now().UTC()
	runtimeMu.Lock()
	tokenRequestsUsed[tokenID]++
	runtimeMu.Unlock()
	_, _ = getWriteDB().Exec(`UPDATE tokens SET requests_used = requests_used + 1, updated_at = ? WHERE id = ?`, now, tokenID)
}

// CountTokens returns total and enabled gateway token counts.
func CountTokens() (total, enabled int64) {
	snap := CurrentSnapshot()
	total = int64(len(snap.TokensByID))
	for _, tk := range snap.TokensByID {
		if tk.Enabled {
			enabled++
		}
	}
	return total, enabled
}

func loadAllTokensFromDB() ([]Token, map[uint]int, error) {
	rows, err := getReadDB().Query(`
		SELECT id, token_hmac, token_preview, name, description, enabled,
		       allowed_channels_json, allowed_models_json, allow_payg_fallback,
		       daily_cost_limit_nano, rate_limit_rpm, max_requests, requests_used,
		       group_multiplier_bp, expires_at, created_at, updated_at
		FROM tokens ORDER BY id DESC`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var tokens []Token
	reqUsed := make(map[uint]int)
	for rows.Next() {
		tk, scanErr := scanTokenRow(rows)
		if scanErr != nil {
			return nil, nil, scanErr
		}
		tokens = append(tokens, tk)
		reqUsed[tk.ID] = tk.RequestsUsed
	}
	return tokens, reqUsed, rows.Err()
}

func scanTokenRow(s rowScanner) (Token, error) {
	var (
		tk            Token
		enabledInt    int
		channelsJSON  string
		modelsJSON    string
		paygInt       int
		dailyLimit    sql.NullInt64
		multBP        sql.NullInt64
		expiresAt     sql.NullTime
	)
	err := s.Scan(
		&tk.ID, &tk.TokenHMAC, &tk.TokenPreview, &tk.Name, &tk.Description, &enabledInt,
		&channelsJSON, &modelsJSON, &paygInt,
		&dailyLimit, &tk.RateLimitRPM, &tk.MaxRequests, &tk.RequestsUsed,
		&multBP, &expiresAt, &tk.CreatedAt, &tk.UpdatedAt,
	)
	if err != nil {
		return Token{}, err
	}
	tk.Enabled = enabledInt != 0
	tk.AllowPaygFallback = paygInt != 0
	tk.AllowedChannels = decodeStringSlice(channelsJSON)
	tk.AllowedModels = decodeStringSlice(modelsJSON)
	tk.DailyCostLimitNano = nullInt64Ptr(dailyLimit)
	tk.GroupMultiplierBP = nullInt64Ptr(multBP)
	tk.ExpiresAt = nullTimePtr(expiresAt)
	return tk, nil
}

func normalizeStringList(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, item := range in {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	return out
}

func mustMarshalStrings(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func FormatAllowedChannelsSummary(channels []string) string {
	if len(channels) == 0 {
		return ""
	}
	return fmt.Sprintf("%s", strings.Join(channels, ","))
}
