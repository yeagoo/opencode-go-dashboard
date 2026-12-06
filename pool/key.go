package pool

import (
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/store"
)

// ErrNoAvailableKey means no enabled, non-cooled-down key exists for the channel/group.
var ErrNoAvailableKey = errors.New("no available key for group")

// Picker is a concurrency-safe credential pool with weighted round-robin scheduling
// and exponential-backoff / quota-aware cooldown.
type Picker struct {
	mu             sync.Mutex
	cursor         map[string]int64
	coolConf       cooldownConfig
	sessions       *SessionAffinityCache
	prefixAffinity *SessionAffinityCache
}

type cooldownConfig struct {
	threshold    int
	baseDuration time.Duration
	maxDuration  time.Duration
}

// NewPicker creates a Picker with default exponential backoff parameters.
func NewPicker() *Picker {
	return &Picker{
		cursor: map[string]int64{},
		coolConf: cooldownConfig{
			threshold:    3,
			baseDuration: 30 * time.Second,
			maxDuration:  10 * time.Minute,
		},
		sessions:       NewSessionAffinityCache(10000, 30*time.Minute),
		prefixAffinity: NewSessionAffinityCache(4096, 15*time.Minute),
	}
}

// Pick selects the next available key for channelOrGroup and marks it used.
func (p *Picker) Pick(channelOrGroup string) (*store.Key, error) {
	keys, err := p.PickAttempts(channelOrGroup)
	if err != nil {
		return nil, err
	}
	chosen := &keys[0]
	p.MarkUsed(chosen.ID)
	chosen.UsageCount++
	now := time.Now().UTC()
	chosen.LastUsedAt = &now
	return chosen, nil
}

// PickAttempts returns all currently available keys for channelOrGroup ordered with
// the weighted round-robin selection first followed by fallback candidates.
func (p *Picker) PickAttempts(channelOrGroup string) ([]store.Key, error) {
	if strings.TrimSpace(channelOrGroup) == "" {
		channelOrGroup = "go"
	}

	keys := store.ListEnabledKeys(channelOrGroup)
	if len(keys) == 0 {
		return nil, ErrNoAvailableKey
	}

	now := time.Now().UTC()
	type candidate struct {
		key    store.Key
		weight int
	}
	var candidates []candidate
	totalWeight := 0
	for _, k := range keys {
		if k.CooldownUntil != nil && k.CooldownUntil.After(now) {
			continue
		}
		w := k.Weight
		if w <= 0 {
			w = 1
		}
		candidates = append(candidates, candidate{key: k, weight: w})
		totalWeight += w
	}
	if len(candidates) == 0 {
		return nil, ErrNoAvailableKey
	}

	p.mu.Lock()
	cursor := p.cursor[channelOrGroup]
	p.cursor[channelOrGroup] = cursor + 1
	p.mu.Unlock()

	pos := cursor % int64(totalWeight)
	if pos < 0 {
		pos += int64(totalWeight)
	}

	chosenIndex := 0
	accumulated := int64(0)
	for i, c := range candidates {
		accumulated += int64(c.weight)
		if pos < accumulated {
			chosenIndex = i
			break
		}
	}

	attempts := make([]store.Key, 0, len(candidates))
	for offset := 0; offset < len(candidates); offset++ {
		c := candidates[(chosenIndex+offset)%len(candidates)]
		attempts = append(attempts, c.key)
	}
	return attempts, nil
}

// MarkUsed updates usage bookkeeping for a key about to be attempted.
func (p *Picker) MarkUsed(keyID uint) {
	store.MarkKeyUsed(keyID)
}

// PickAll returns every currently available key matching channelOrGroup.
func (p *Picker) PickAll(channelOrGroup string) ([]store.Key, error) {
	if strings.TrimSpace(channelOrGroup) == "" {
		channelOrGroup = "go"
	}
	now := time.Now().UTC()
	var out []store.Key
	for _, k := range store.ListEnabledKeys(channelOrGroup) {
		if k.CooldownUntil != nil && k.CooldownUntil.After(now) {
			continue
		}
		out = append(out, k)
	}
	return out, nil
}

// MarkSuccess resets a key's fail counter and clears cooldown.
func (p *Picker) MarkSuccess(keyID uint) {
	store.MarkKeySuccess(keyID)
}

// MarkFailure atomically increments fail_count and applies exponential backoff
// cooldown once threshold is reached, without clearing any active longer cooldown.
func (p *Picker) MarkFailure(keyID uint) {
	if _, err := store.GetKeyByID(keyID); err != nil {
		return
	}
	newCount := store.IncrementKeyFailCount(keyID)
	if newCount < p.coolConf.threshold {
		return
	}
	exp := float64(newCount - p.coolConf.threshold)
	dur := time.Duration(float64(p.coolConf.baseDuration) * math.Pow(2, exp))
	if dur > p.coolConf.maxDuration {
		dur = p.coolConf.maxDuration
	}
	t := time.Now().UTC().Add(dur)
	store.SetKeyFailure(keyID, newCount, &t)
}

// MarkFailureWithQuota applies quota-aware cooldown for upstream 429 and auth
// cooldown for 401; non-credential errors only increment fail_count.
func (p *Picker) MarkFailureWithQuota(keyID uint, statusCode int, errBody []byte, snapshot string) {
	if statusCode == http.StatusUnauthorized {
		p.MarkFailure(keyID)
		return
	}
	if !isCooldownStatus(statusCode) {
		p.markFailureCountOnly(keyID)
		return
	}

	k, err := store.GetKeyByID(keyID)
	if err != nil {
		return
	}
	if strings.TrimSpace(snapshot) == "" {
		snapshot = k.QuotaSnapshotJSON
	}
	bucket, resetInSec, ok := parse429QuotaBucket(errBody, snapshot)
	if !ok || resetInSec <= 0 {
		p.MarkFailure(keyID)
		return
	}

	dur := time.Duration(resetInSec) * time.Second
	if dur > 7*24*time.Hour {
		log.Printf("warn: key %d quota cooldown from %s bucket is long: %s", keyID, bucket, dur)
	}
	until := time.Now().UTC().Add(dur)
	store.SetKeyFailure(k.ID, k.FailCount+1, &until)
	if strings.TrimSpace(k.QuotaScope) != "" && (bucket == "monthly" || bucket == "weekly" || bucket == "rolling") {
		store.CooldownQuotaScope(k.Channel, k.QuotaScope, until, bucket+" quota exhausted")
	}
}

func isCooldownStatus(statusCode int) bool {
	return statusCode == http.StatusUnauthorized || statusCode == http.StatusTooManyRequests
}

func (p *Picker) markFailureCountOnly(keyID uint) {
	store.IncrementKeyFailCount(keyID)
}

type quotaSnapshotBucket struct {
	UsagePercent int   `json:"usagePercent"`
	ResetInSec   int64 `json:"resetInSec"`
}

type quotaSnapshotPayload struct {
	Quota struct {
		Rolling quotaSnapshotBucket `json:"rolling"`
		Weekly  quotaSnapshotBucket `json:"weekly"`
		Monthly quotaSnapshotBucket `json:"monthly"`
	} `json:"quota"`
}

var quotaBucketPattern = regexp.MustCompile(`(?i)\b(rolling|weekly|monthly)\b`)

func parse429QuotaBucket(body []byte, snapshot string) (string, int64, bool) {
	payload, ok := decodeQuotaSnapshot(snapshot)
	if !ok {
		return "", 0, false
	}

	// If multiple windows report >=100%, wait until the LATEST reset across blocking windows.
	bestName := ""
	bestReset := int64(0)
	for _, b := range []struct {
		name string
		val  quotaSnapshotBucket
	}{
		{"rolling", payload.Quota.Rolling},
		{"weekly", payload.Quota.Weekly},
		{"monthly", payload.Quota.Monthly},
	} {
		if b.val.UsagePercent >= 100 && b.val.ResetInSec > bestReset {
			bestName = b.name
			bestReset = b.val.ResetInSec
		}
	}
	if bestName != "" {
		return bestName, bestReset, true
	}

	if hint := quotaBucketHint(body); hint != "" {
		b := quotaSnapshotBucketByName(payload, hint)
		if b.ResetInSec > 0 {
			return hint, b.ResetInSec, true
		}
	}

	if payload.Quota.Rolling.ResetInSec > 0 {
		return "rolling", payload.Quota.Rolling.ResetInSec, true
	}
	return "", 0, false
}

func decodeQuotaSnapshot(snapshot string) (quotaSnapshotPayload, bool) {
	var payload quotaSnapshotPayload
	if strings.TrimSpace(snapshot) == "" {
		return payload, false
	}
	if err := json.Unmarshal([]byte(snapshot), &payload); err != nil {
		return payload, false
	}
	return payload, true
}

func quotaBucketHint(body []byte) string {
	body = []byte(strings.ToLower(string(body)))
	if len(body) == 0 {
		return ""
	}
	var payload any
	if err := json.Unmarshal(body, &payload); err == nil {
		if hint := quotaBucketHintFromPayload(payload); hint != "" {
			return hint
		}
	}
	match := quotaBucketPattern.FindSubmatch(body)
	if len(match) == 2 {
		return string(match[1])
	}
	return ""
}

func quotaBucketHintFromPayload(v any) string {
	switch value := v.(type) {
	case map[string]any:
		for _, key := range []string{"bucket", "quota", "type", "code", "message", "detail", "error", "error_description"} {
			if hint := quotaBucketHintFromPayload(value[key]); hint != "" {
				return hint
			}
		}
		for _, item := range value {
			if hint := quotaBucketHintFromPayload(item); hint != "" {
				return hint
			}
		}
	case []any:
		for _, item := range value {
			if hint := quotaBucketHintFromPayload(item); hint != "" {
				return hint
			}
		}
	case string:
		match := quotaBucketPattern.FindStringSubmatch(value)
		if len(match) == 2 {
			return strings.ToLower(match[1])
		}
	}
	return ""
}

func quotaSnapshotBucketByName(payload quotaSnapshotPayload, name string) quotaSnapshotBucket {
	switch name {
	case "monthly":
		return payload.Quota.Monthly
	case "weekly":
		return payload.Quota.Weekly
	default:
		return payload.Quota.Rolling
	}
}

// ResetCooldown manually clears a key's fail count and cooldown.
func (p *Picker) ResetCooldown(keyID uint) {
	store.MarkKeySuccess(keyID)
}

// AllByGroup returns all keys matching channelOrGroup (all keys if empty).
func AllByGroup(channelOrGroup string) ([]store.Key, error) {
	return store.ListKeys(channelOrGroup)
}

// PoolStats summarizes key health counts for a channel/group.
type PoolStats struct {
	Total     int `json:"total"`
	Enabled   int `json:"enabled"`
	Available int `json:"available"`
	Cooldown  int `json:"cooldown"`
}

// Stats returns pool health stats for channelOrGroup.
func (p *Picker) Stats(channelOrGroup string) PoolStats {
	all, _ := store.ListKeys(channelOrGroup)
	now := time.Now().UTC()
	var s PoolStats
	s.Total = len(all)
	for _, k := range all {
		if !k.Enabled {
			continue
		}
		s.Enabled++
		if k.CooldownUntil != nil && k.CooldownUntil.After(now) {
			s.Cooldown++
			continue
		}
		s.Available++
	}
	return s
}
