package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/internal/security"
)

// Key represents an upstream API credential belonging to a channel pool.
// Plaintext Value lives strictly in backend memory and is never serialized to JSON.
type Key struct {
	ID                uint       `json:"id"`
	Channel           string     `json:"channel"` // go | zen | ollama
	Group             string     `json:"group"`   // Alias / key_group (defaults to channel if empty for compatibility)
	KeyGroup          string     `json:"key_group"`
	QuotaScope        string     `json:"quota_scope"`
	Value             string     `json:"-"` // Decrypted plaintext kept only in backend memory
	ValuePreview      string     `json:"value_preview"`
	Label             string     `json:"label"`
	Enabled           bool       `json:"enabled"`
	Weight            int        `json:"weight"`
	ProxyURL          string     `json:"proxy_url"`
	PlanTier          string     `json:"plan_tier"`
	RollingPct        *float64   `json:"rolling_pct,omitempty"`
	RollingStatus     string     `json:"rolling_status,omitempty"`
	RollingResetAt    *time.Time `json:"rolling_reset_at,omitempty"`
	WeeklyPct         *float64   `json:"weekly_pct,omitempty"`
	WeeklyStatus      string     `json:"weekly_status,omitempty"`
	WeeklyResetAt     *time.Time `json:"weekly_reset_at,omitempty"`
	MonthlyPct        *float64   `json:"monthly_pct,omitempty"`
	MonthlyStatus     string     `json:"monthly_status,omitempty"`
	MonthlyResetAt    *time.Time `json:"monthly_reset_at,omitempty"`
	QuotaSnapshotJSON string     `json:"-"`
	QuotaCheckedAt    *time.Time `json:"quota_checked_at,omitempty"`
	QuotaError        string     `json:"quota_error,omitempty"`
	FailCount         int        `json:"fail_count"`
	CooldownUntil     *time.Time `json:"cooldown_until,omitempty"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	UsageCount        int64      `json:"usage_count"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// CreateKeyInput holds parameters for creating an upstream credential.
type CreateKeyInput struct {
	Channel    string
	KeyGroup   string
	QuotaScope string
	Value      string
	Label      string
	Enabled    *bool
	Weight     int
	ProxyURL   string
	PlanTier   string
}

// UpdateKeyInput holds optional partial updates for an upstream credential.
type UpdateKeyInput struct {
	Channel    *string
	KeyGroup   *string
	QuotaScope *string
	Value      *string
	Label      *string
	Enabled    *bool
	Weight     *int
	ProxyURL   *string
	PlanTier   *string
}

// QuotaUpdate holds updated three-window quota snapshots for a key.
type QuotaUpdate struct {
	RollingPct        *float64
	RollingStatus     string
	RollingResetAt    *time.Time
	WeeklyPct         *float64
	WeeklyStatus      string
	WeeklyResetAt     *time.Time
	MonthlyPct        *float64
	MonthlyStatus     string
	MonthlyResetAt    *time.Time
	QuotaSnapshotJSON string
	QuotaCheckedAt    time.Time
	QuotaError        string
	PlanTier          string
}

// NormalizeChannel canonicalizes supported upstream channel identifiers.
func NormalizeChannel(ch string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(ch))
	if c == "" {
		c = "go"
	}
	switch c {
	case "go", "ollama":
		return c, nil
	default:
		return "", fmt.Errorf("unsupported channel %q (must be go or ollama)", ch)
	}
}

func effectiveGroup(channel, keyGroup string) string {
	g := strings.TrimSpace(keyGroup)
	if g != "" {
		return g
	}
	return channel
}

// CreateKey encrypts and stores an upstream API credential, then refreshes the snapshot.
func CreateKey(in CreateKeyInput) (*Key, error) {
	ch, err := NormalizeChannel(in.Channel)
	if err != nil {
		return nil, err
	}
	plain := strings.TrimSpace(in.Value)
	if plain == "" {
		return nil, errors.New("key value is required")
	}
	cipherVal, err := security.EncryptSecret(plain)
	if err != nil {
		return nil, err
	}
	hashVal, err := security.HashKey(plain)
	if err != nil {
		return nil, err
	}
	preview := security.MaskSecret(plain)
	weight := in.Weight
	if weight <= 0 {
		weight = 1
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now := time.Now().UTC()

	res, err := getWriteDB().Exec(`
		INSERT INTO keys (
			channel, key_group, quota_scope, value_ciphertext, value_hash, value_preview,
			label, enabled, weight, proxy_url, plan_tier, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ch,
		strings.TrimSpace(in.KeyGroup),
		strings.TrimSpace(in.QuotaScope),
		cipherVal,
		hashVal,
		preview,
		strings.TrimSpace(in.Label),
		boolToInt(enabled),
		weight,
		strings.TrimSpace(in.ProxyURL),
		strings.TrimSpace(in.PlanTier),
		now,
		now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicateKey
		}
		return nil, err
	}
	id64, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	id := uint(id64)
	updateKeyRuntime(id, func(rt *KeyRuntime) {})
	_ = ReloadSnapshot()
	return GetKeyByID(id)
}

// GetKeyByID returns a key with decrypted Value and live runtime state overlaid.
func GetKeyByID(id uint) (*Key, error) {
	if snap := snapshotPtr.Load(); snap != nil {
		if k, ok := snap.KeysByID[id]; ok {
			out := overlayKeyRuntime(k)
			return &out, nil
		}
	}
	k, _, err := loadKeyByIDFromDB(id)
	if err != nil {
		return nil, err
	}
	out := overlayKeyRuntime(*k)
	return &out, nil
}

// ListKeys returns keys optionally filtered by channel ("go"|"zen"|"ollama") or key_group.
func ListKeys(channelOrGroup string) ([]Key, error) {
	filter := strings.ToLower(strings.TrimSpace(channelOrGroup))
	snap := CurrentSnapshot()
	var out []Key
	for _, k := range snap.KeysByID {
		if filter != "" && k.Channel != filter && strings.ToLower(k.KeyGroup) != filter {
			continue
		}
		out = append(out, overlayKeyRuntime(k))
	}
	// Deterministic ascending ID order.
	sortKeysByID(out)
	return out, nil
}

// ListEnabledKeys returns enabled keys matching channel or key_group from snapshot + runtime.
func ListEnabledKeys(channelOrGroup string) []Key {
	filter := strings.ToLower(strings.TrimSpace(channelOrGroup))
	snap := CurrentSnapshot()
	var out []Key
	for _, k := range snap.KeysByID {
		if !k.Enabled {
			continue
		}
		if filter != "" && k.Channel != filter && strings.ToLower(k.KeyGroup) != filter {
			continue
		}
		out = append(out, overlayKeyRuntime(k))
	}
	sortKeysByID(out)
	return out
}

// UpdateKey updates static configuration attributes for a key and reloads the snapshot.
func UpdateKey(id uint, in UpdateKeyInput) (*Key, error) {
	cur, err := GetKeyByID(id)
	if err != nil {
		return nil, err
	}

	nextChannel := cur.Channel
	if in.Channel != nil {
		ch, err := NormalizeChannel(*in.Channel)
		if err != nil {
			return nil, err
		}
		nextChannel = ch
	}
	nextKeyGroup := cur.KeyGroup
	if in.KeyGroup != nil {
		nextKeyGroup = strings.TrimSpace(*in.KeyGroup)
	}
	nextScope := cur.QuotaScope
	if in.QuotaScope != nil {
		nextScope = strings.TrimSpace(*in.QuotaScope)
	}
	nextLabel := cur.Label
	if in.Label != nil {
		nextLabel = strings.TrimSpace(*in.Label)
	}
	nextWeight := cur.Weight
	if in.Weight != nil {
		nextWeight = *in.Weight
		if nextWeight <= 0 {
			nextWeight = 1
		}
	}
	nextProxy := cur.ProxyURL
	if in.ProxyURL != nil {
		nextProxy = strings.TrimSpace(*in.ProxyURL)
	}
	nextTier := cur.PlanTier
	if in.PlanTier != nil {
		nextTier = strings.TrimSpace(*in.PlanTier)
	}
	nextEnabled := cur.Enabled
	if in.Enabled != nil {
		nextEnabled = *in.Enabled
	}

	var sets []string
	var args []any
	sets = append(sets, "channel = ?", "key_group = ?", "quota_scope = ?", "label = ?", "enabled = ?", "weight = ?", "proxy_url = ?", "plan_tier = ?", "updated_at = ?")
	now := time.Now().UTC()
	args = append(args, nextChannel, nextKeyGroup, nextScope, nextLabel, boolToInt(nextEnabled), nextWeight, nextProxy, nextTier, now)

	secretChanged := false
	if in.Value != nil && strings.TrimSpace(*in.Value) != "" {
		plain := strings.TrimSpace(*in.Value)
		cipherVal, err := security.EncryptSecret(plain)
		if err != nil {
			return nil, err
		}
		hashVal, err := security.HashKey(plain)
		if err != nil {
			return nil, err
		}
		sets = append(sets, "value_ciphertext = ?", "value_hash = ?", "value_preview = ?")
		args = append(args, cipherVal, hashVal, security.MaskSecret(plain))
		secretChanged = true
	}
	if secretChanged || (in.Channel != nil && nextChannel != cur.Channel) {
		sets = append(sets,
			"rolling_pct = NULL", "rolling_status = ''", "rolling_reset_at = NULL",
			"weekly_pct = NULL", "weekly_status = ''", "weekly_reset_at = NULL",
			"monthly_pct = NULL", "monthly_status = ''", "monthly_reset_at = NULL",
			"quota_snapshot_json = ''", "quota_checked_at = NULL", "quota_error = ''",
		)
	}
	if !nextEnabled {
		sets = append(sets, "fail_count = 0", "cooldown_until = NULL")
	}

	args = append(args, id)
	_, err = getWriteDB().Exec(`UPDATE keys SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicateKey
		}
		return nil, err
	}

	if secretChanged || (in.Channel != nil && nextChannel != cur.Channel) {
		updateKeyRuntime(id, func(rt *KeyRuntime) {
			if in.PlanTier == nil {
				rt.PlanTier = ""
			}
			rt.RollingPct = nil
			rt.RollingStatus = ""
			rt.RollingResetAt = nil
			rt.WeeklyPct = nil
			rt.WeeklyStatus = ""
			rt.WeeklyResetAt = nil
			rt.MonthlyPct = nil
			rt.MonthlyStatus = ""
			rt.MonthlyResetAt = nil
			rt.QuotaSnapshotJSON = ""
			rt.QuotaCheckedAt = nil
			rt.QuotaError = ""
		})
	}
	if in.PlanTier != nil {
		updateKeyRuntime(id, func(rt *KeyRuntime) {
			rt.PlanTier = nextTier
		})
	}
	if !nextEnabled {
		updateKeyRuntime(id, func(rt *KeyRuntime) {
			rt.FailCount = 0
			rt.CooldownUntil = nil
		})
	}

	_ = ReloadSnapshot()
	return GetKeyByID(id)
}

// ToggleKey flips enabled status (and clears cooldown when disabling).
func ToggleKey(id uint) (*Key, error) {
	k, err := GetKeyByID(id)
	if err != nil {
		return nil, err
	}
	next := !k.Enabled
	return UpdateKey(id, UpdateKeyInput{Enabled: &next})
}

// DeleteKey removes a key from SQLite and memory snapshot/runtime.
func DeleteKey(id uint) error {
	res, err := getWriteDB().Exec(`DELETE FROM keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	deleteKeyRuntime(id)
	return ReloadSnapshot()
}

// MarkKeyUsed updates usage_count and last_used_at in runtime state and SQLite.
func MarkKeyUsed(id uint) {
	now := time.Now().UTC()
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		rt.LastUsedAt = &now
		rt.UsageCount++
	})
	_, _ = getWriteDB().Exec(`UPDATE keys SET last_used_at = ?, usage_count = usage_count + 1, updated_at = ? WHERE id = ?`, now, now, id)
}

// MarkKeySuccess clears failure counters and active cooldowns.
func MarkKeySuccess(id uint) {
	now := time.Now().UTC()
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		rt.FailCount = 0
		rt.CooldownUntil = nil
	})
	_, _ = getWriteDB().Exec(`UPDATE keys SET fail_count = 0, cooldown_until = NULL, updated_at = ? WHERE id = ?`, now, id)
}

// SetKeyFailure updates fail_count and optionally extends cooldown_until without
// clearing or shortening an already-active longer cooldown (e.g. quota-scope cooldown).
func SetKeyFailure(id uint, failCount int, cooldownUntil *time.Time) {
	now := time.Now().UTC()
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		if failCount > rt.FailCount {
			rt.FailCount = failCount
		}
		if cooldownUntil != nil && (rt.CooldownUntil == nil || cooldownUntil.After(*rt.CooldownUntil)) {
			rt.CooldownUntil = cloneTimePtr(cooldownUntil)
		}
	})
	if cooldownUntil == nil {
		_, _ = getWriteDB().Exec(`UPDATE keys SET fail_count = CASE WHEN fail_count < ? THEN ? ELSE fail_count END, updated_at = ? WHERE id = ?`, failCount, failCount, now, id)
		return
	}
	_, _ = getWriteDB().Exec(`UPDATE keys SET fail_count = CASE WHEN fail_count < ? THEN ? ELSE fail_count END, cooldown_until = CASE WHEN cooldown_until IS NULL OR cooldown_until < ? THEN ? ELSE cooldown_until END, updated_at = ? WHERE id = ?`,
		failCount, failCount, *cooldownUntil, *cooldownUntil, now, id)
}

// IncrementKeyFailCount atomically increments fail_count without altering
// cooldown_until and returns the new fail count.
func IncrementKeyFailCount(id uint) int {
	now := time.Now().UTC()
	var newCount int
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		rt.FailCount++
		newCount = rt.FailCount
	})
	_, _ = getWriteDB().Exec(`UPDATE keys SET fail_count = fail_count + 1, updated_at = ? WHERE id = ?`, now, id)
	return newCount
}

// CooldownQuotaScope applies a cooldown (and optional error note) across all keys
// sharing quota_scope so sibling keys on the same subscription account back off together.
func CooldownQuotaScope(channel, scope string, until time.Time, reason string) []uint {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	now := time.Now().UTC()
	snap := CurrentSnapshot()
	var affected []uint
	for _, k := range snap.KeysByID {
		if k.Channel == channel && strings.TrimSpace(k.QuotaScope) == scope {
			affected = append(affected, k.ID)
			updateKeyRuntime(k.ID, func(rt *KeyRuntime) {
				if rt.CooldownUntil == nil || until.After(*rt.CooldownUntil) {
					rt.CooldownUntil = &until
				}
				if reason != "" {
					rt.QuotaError = reason
				}
			})
		}
	}
	if len(affected) > 0 {
		_, _ = getWriteDB().Exec(`UPDATE keys SET cooldown_until = CASE WHEN cooldown_until IS NULL OR cooldown_until < ? THEN ? ELSE cooldown_until END, quota_error = CASE WHEN ? != '' THEN ? ELSE quota_error END, updated_at = ? WHERE channel = ? AND quota_scope = ?`,
			until, until, reason, reason, now, channel, scope)
	}
	return affected
}

// DisableKey marks a key disabled and sets a long cooldown.
func DisableKey(id uint, reason string) {
	now := time.Now().UTC()
	farFuture := now.Add(365 * 24 * time.Hour)
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		rt.CooldownUntil = &farFuture
		if reason != "" {
			rt.QuotaError = reason
		}
	})
	_, _ = getWriteDB().Exec(`UPDATE keys SET enabled = 0, cooldown_until = ?, quota_error = CASE WHEN ? != '' THEN ? ELSE quota_error END, updated_at = ? WHERE id = ?`,
		farFuture, reason, reason, now, id)
	_ = ReloadSnapshot()
}

// UpdateKeyQuota persists three-window Go quota telemetry for a key (and optionally mirrors to matching scope).
func UpdateKeyQuota(id uint, q QuotaUpdate) {
	now := q.QuotaCheckedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	updateKeyRuntime(id, func(rt *KeyRuntime) {
		if pt := strings.TrimSpace(q.PlanTier); pt != "" {
			rt.PlanTier = pt
		}
		rt.RollingPct = cloneFloatPtr(q.RollingPct)
		rt.RollingStatus = q.RollingStatus
		rt.RollingResetAt = cloneTimePtr(q.RollingResetAt)
		rt.WeeklyPct = cloneFloatPtr(q.WeeklyPct)
		rt.WeeklyStatus = q.WeeklyStatus
		rt.WeeklyResetAt = cloneTimePtr(q.WeeklyResetAt)
		rt.MonthlyPct = cloneFloatPtr(q.MonthlyPct)
		rt.MonthlyStatus = q.MonthlyStatus
		rt.MonthlyResetAt = cloneTimePtr(q.MonthlyResetAt)
		rt.QuotaSnapshotJSON = q.QuotaSnapshotJSON
		rt.QuotaCheckedAt = &now
		rt.QuotaError = q.QuotaError
	})
	_, _ = getWriteDB().Exec(`
		UPDATE keys SET
			plan_tier = CASE WHEN ? != '' THEN ? ELSE plan_tier END,
			rolling_pct = ?, rolling_status = ?, rolling_reset_at = ?,
			weekly_pct = ?, weekly_status = ?, weekly_reset_at = ?,
			monthly_pct = ?, monthly_status = ?, monthly_reset_at = ?,
			quota_snapshot_json = ?, quota_checked_at = ?, quota_error = ?, updated_at = ?
		WHERE id = ?`,
		q.PlanTier, q.PlanTier,
		nullableFloat(q.RollingPct), q.RollingStatus, nullableTime(q.RollingResetAt),
		nullableFloat(q.WeeklyPct), q.WeeklyStatus, nullableTime(q.WeeklyResetAt),
		nullableFloat(q.MonthlyPct), q.MonthlyStatus, nullableTime(q.MonthlyResetAt),
		q.QuotaSnapshotJSON, now, q.QuotaError, now, id,
	)
}

// CountKeys returns total and enabled upstream credential counts.
func CountKeys() (total, enabled int64) {
	snap := CurrentSnapshot()
	total = int64(len(snap.KeysByID))
	for _, k := range snap.KeysByID {
		if k.Enabled {
			enabled++
		}
	}
	return total, enabled
}

func loadAllKeysFromDB() ([]Key, map[uint]*KeyRuntime, error) {
	rows, err := getReadDB().Query(`
		SELECT id, channel, key_group, quota_scope, value_ciphertext, value_preview,
		       label, enabled, weight, proxy_url, plan_tier,
		       rolling_pct, rolling_status, rolling_reset_at,
		       weekly_pct, weekly_status, weekly_reset_at,
		       monthly_pct, monthly_status, monthly_reset_at,
		       quota_snapshot_json, quota_checked_at, quota_error,
		       fail_count, cooldown_until, last_used_at, usage_count,
		       created_at, updated_at
		FROM keys ORDER BY id ASC`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var keys []Key
	runtimes := make(map[uint]*KeyRuntime)
	for rows.Next() {
		k, rt, scanErr := scanKeyRow(rows)
		if scanErr != nil {
			return nil, nil, scanErr
		}
		keys = append(keys, k)
		runtimes[k.ID] = rt
	}
	return keys, runtimes, rows.Err()
}

func loadKeyByIDFromDB(id uint) (*Key, *KeyRuntime, error) {
	row := getReadDB().QueryRow(`
		SELECT id, channel, key_group, quota_scope, value_ciphertext, value_preview,
		       label, enabled, weight, proxy_url, plan_tier,
		       rolling_pct, rolling_status, rolling_reset_at,
		       weekly_pct, weekly_status, weekly_reset_at,
		       monthly_pct, monthly_status, monthly_reset_at,
		       quota_snapshot_json, quota_checked_at, quota_error,
		       fail_count, cooldown_until, last_used_at, usage_count,
		       created_at, updated_at
		FROM keys WHERE id = ?`, id)
	k, rt, err := scanKeyRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return &k, rt, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanKeyRow(s rowScanner) (Key, *KeyRuntime, error) {
	var (
		k               Key
		cipherVal       string
		enabledInt      int
		rollingPct      sql.NullFloat64
		rollingReset    sql.NullTime
		weeklyPct       sql.NullFloat64
		weeklyReset     sql.NullTime
		monthlyPct      sql.NullFloat64
		monthlyReset    sql.NullTime
		quotaChecked    sql.NullTime
		cooldownUntil   sql.NullTime
		lastUsedAt      sql.NullTime
	)
	err := s.Scan(
		&k.ID, &k.Channel, &k.KeyGroup, &k.QuotaScope, &cipherVal, &k.ValuePreview,
		&k.Label, &enabledInt, &k.Weight, &k.ProxyURL, &k.PlanTier,
		&rollingPct, &k.RollingStatus, &rollingReset,
		&weeklyPct, &k.WeeklyStatus, &weeklyReset,
		&monthlyPct, &k.MonthlyStatus, &monthlyReset,
		&k.QuotaSnapshotJSON, &quotaChecked, &k.QuotaError,
		&k.FailCount, &cooldownUntil, &lastUsedAt, &k.UsageCount,
		&k.CreatedAt, &k.UpdatedAt,
	)
	if err != nil {
		return Key{}, nil, err
	}
	k.Enabled = enabledInt != 0
	k.Group = effectiveGroup(k.Channel, k.KeyGroup)
	if plain, err := security.DecryptSecret(cipherVal); err != nil {
		log.Printf("warn: cannot decrypt key %d (%s): %v", k.ID, k.Channel, err)
	} else {
		k.Value = plain
		if k.ValuePreview == "" {
			k.ValuePreview = security.MaskSecret(plain)
		}
	}

	k.RollingPct = nullFloatPtr(rollingPct)
	k.RollingResetAt = nullTimePtr(rollingReset)
	k.WeeklyPct = nullFloatPtr(weeklyPct)
	k.WeeklyResetAt = nullTimePtr(weeklyReset)
	k.MonthlyPct = nullFloatPtr(monthlyPct)
	k.MonthlyResetAt = nullTimePtr(monthlyReset)
	k.QuotaCheckedAt = nullTimePtr(quotaChecked)
	k.CooldownUntil = nullTimePtr(cooldownUntil)
	k.LastUsedAt = nullTimePtr(lastUsedAt)

	rt := &KeyRuntime{
		PlanTier:          k.PlanTier,
		RollingPct:        cloneFloatPtr(k.RollingPct),
		RollingStatus:     k.RollingStatus,
		RollingResetAt:    cloneTimePtr(k.RollingResetAt),
		WeeklyPct:         cloneFloatPtr(k.WeeklyPct),
		WeeklyStatus:      k.WeeklyStatus,
		WeeklyResetAt:     cloneTimePtr(k.WeeklyResetAt),
		MonthlyPct:        cloneFloatPtr(k.MonthlyPct),
		MonthlyStatus:     k.MonthlyStatus,
		MonthlyResetAt:    cloneTimePtr(k.MonthlyResetAt),
		QuotaSnapshotJSON: k.QuotaSnapshotJSON,
		QuotaCheckedAt:    cloneTimePtr(k.QuotaCheckedAt),
		QuotaError:        k.QuotaError,
		FailCount:         k.FailCount,
		CooldownUntil:     cloneTimePtr(k.CooldownUntil),
		LastUsedAt:        cloneTimePtr(k.LastUsedAt),
		UsageCount:        k.UsageCount,
	}
	return k, rt, nil
}

func sortKeysByID(keys []Key) {
	for i := 1; i < len(keys); i++ {
		cur := keys[i]
		j := i - 1
		for j >= 0 && keys[j].ID > cur.ID {
			keys[j+1] = keys[j]
			j--
		}
		keys[j+1] = cur
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullableTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC()
}

func nullableFloat(f *float64) any {
	if f == nil {
		return nil
	}
	return *f
}

func nullableInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullTimePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}

func nullFloatPtr(nf sql.NullFloat64) *float64 {
	if !nf.Valid {
		return nil
	}
	v := nf.Float64
	return &v
}

func nullInt64Ptr(ni sql.NullInt64) *int64 {
	if !ni.Valid {
		return nil
	}
	v := ni.Int64
	return &v
}
