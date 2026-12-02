package store

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

// ConfigSnapshot holds immutable point-in-time configuration loaded from SQLite.
// Runtime counters (fail_count, cooldown_until, quotas, daily spend) live outside
// this snapshot in runtimeState so reloading config never clobbers live state.
type ConfigSnapshot struct {
	TokensByHMAC  map[string]Token
	TokensByID    map[uint]Token
	KeysByID      map[uint]Key
	KeysByChannel map[string][]Key
	RoutesByID    map[string]config.ModelRoute
	Mappings      map[string]string
}

// KeyRuntime captures mutable runtime health and quota telemetry for one upstream Key.
type KeyRuntime struct {
	PlanTier          string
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
	QuotaCheckedAt    *time.Time
	QuotaError        string
	FailCount         int
	CooldownUntil     *time.Time
	LastUsedAt        *time.Time
	UsageCount        int64
}

var (
	snapshotPtr atomic.Pointer[ConfigSnapshot]

	runtimeMu         sync.RWMutex
	keyRuntimeMap     = map[uint]*KeyRuntime{}
	tokenDailySpend   = map[string]int64{} // "<tokenID>:<YYYY-MM-DD>" -> nanodollars
	tokenRequestsUsed = map[uint]int{}
)

// InitCacheAndRuntime hydrates both the immutable config snapshot and live runtime
// counters from SQLite on process startup.
func InitCacheAndRuntime() error {
	snap, krt, reqUsed, spendMap, err := loadSnapshotAndRuntime()
	if err != nil {
		return err
	}
	runtimeMu.Lock()
	keyRuntimeMap = krt
	tokenRequestsUsed = reqUsed
	tokenDailySpend = spendMap
	runtimeMu.Unlock()

	snapshotPtr.Store(snap)
	return nil
}

// ReloadSnapshot refreshes immutable config entries (tokens, keys config, routes,
// mappings) from SQLite without overwriting mutable runtime counters/cooldowns.
func ReloadSnapshot() error {
	snap, _, _, _, err := loadSnapshotAndRuntime()
	if err != nil {
		return err
	}
	snapshotPtr.Store(snap)
	return nil
}

// CurrentSnapshot returns the latest published immutable config snapshot.
func CurrentSnapshot() *ConfigSnapshot {
	if s := snapshotPtr.Load(); s != nil {
		return s
	}
	return &ConfigSnapshot{
		TokensByHMAC:  map[string]Token{},
		TokensByID:    map[uint]Token{},
		KeysByID:      map[uint]Key{},
		KeysByChannel: map[string][]Key{},
		RoutesByID:    map[string]config.ModelRoute{},
		Mappings:      map[string]string{},
	}
}

func loadSnapshotAndRuntime() (*ConfigSnapshot, map[uint]*KeyRuntime, map[uint]int, map[string]int64, error) {
	keys, krt, err := loadAllKeysFromDB()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tokens, reqUsed, err := loadAllTokensFromDB()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	routes, err := LoadModelRoutes()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mappings, err := LoadModelMappings()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	todayUTC := time.Now().UTC().Format("2006-01-02")
	spendMap, err := loadDailySpendForDayFromDB(todayUTC)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	snap := &ConfigSnapshot{
		TokensByHMAC:  make(map[string]Token, len(tokens)),
		TokensByID:    make(map[uint]Token, len(tokens)),
		KeysByID:      make(map[uint]Key, len(keys)),
		KeysByChannel: make(map[string][]Key),
		RoutesByID:    make(map[string]config.ModelRoute, len(routes)),
		Mappings:      make(map[string]string, len(mappings)),
	}
	for _, tk := range tokens {
		snap.TokensByHMAC[tk.TokenHMAC] = tk
		snap.TokensByID[tk.ID] = tk
	}
	for _, k := range keys {
		// Config snapshot stores static credential fields; mutable health is overlaid cleanly on read.
		snap.KeysByID[k.ID] = k
		snap.KeysByChannel[k.Channel] = append(snap.KeysByChannel[k.Channel], k)
	}
	for _, r := range routes {
		mr := ModelRouteFromRow(r)
		snap.RoutesByID[mr.ID] = mr
	}
	for _, m := range mappings {
		snap.Mappings[m.SourceModel] = m.TargetModel
	}
	return snap, krt, reqUsed, spendMap, nil
}

func overlayKeyRuntime(k Key) Key {
	runtimeMu.RLock()
	rt, ok := keyRuntimeMap[k.ID]
	if ok {
		if rt.PlanTier != "" {
			k.PlanTier = rt.PlanTier
		}
		k.RollingPct = cloneFloatPtr(rt.RollingPct)
		k.RollingStatus = rt.RollingStatus
		k.RollingResetAt = cloneTimePtr(rt.RollingResetAt)
		k.WeeklyPct = cloneFloatPtr(rt.WeeklyPct)
		k.WeeklyStatus = rt.WeeklyStatus
		k.WeeklyResetAt = cloneTimePtr(rt.WeeklyResetAt)
		k.MonthlyPct = cloneFloatPtr(rt.MonthlyPct)
		k.MonthlyStatus = rt.MonthlyStatus
		k.MonthlyResetAt = cloneTimePtr(rt.MonthlyResetAt)
		k.QuotaSnapshotJSON = rt.QuotaSnapshotJSON
		k.QuotaCheckedAt = cloneTimePtr(rt.QuotaCheckedAt)
		k.QuotaError = rt.QuotaError
		k.FailCount = rt.FailCount
		k.CooldownUntil = cloneTimePtr(rt.CooldownUntil)
		k.LastUsedAt = cloneTimePtr(rt.LastUsedAt)
		k.UsageCount = rt.UsageCount
	}
	runtimeMu.RUnlock()
	return k
}

func updateKeyRuntime(keyID uint, fn func(rt *KeyRuntime)) {
	runtimeMu.Lock()
	rt, ok := keyRuntimeMap[keyID]
	if !ok {
		rt = &KeyRuntime{}
		keyRuntimeMap[keyID] = rt
	}
	fn(rt)
	runtimeMu.Unlock()
}

func deleteKeyRuntime(keyID uint) {
	runtimeMu.Lock()
	delete(keyRuntimeMap, keyID)
	runtimeMu.Unlock()
}

// TokenDailySpendNano returns today's (UTC) tracked spend in nanodollars for tokenID.
func TokenDailySpendNano(tokenID uint, now time.Time) int64 {
	day := now.UTC().Format("2006-01-02")
	key := fmt.Sprintf("%d:%s", tokenID, day)
	runtimeMu.RLock()
	v := tokenDailySpend[key]
	runtimeMu.RUnlock()
	return v
}

// AddTokenDailySpendNano atomically adds spend to the in-memory UTC day counter.
func AddTokenDailySpendNano(tokenID uint, now time.Time, deltaNano int64) {
	if tokenID == 0 || deltaNano <= 0 {
		return
	}
	day := now.UTC().Format("2006-01-02")
	key := fmt.Sprintf("%d:%s", tokenID, day)
	suffix := ":" + day

	runtimeMu.Lock()
	tokenDailySpend[key] += deltaNano
	// Prune stale day keys if map grows across midnight.
	if len(tokenDailySpend) > 512 {
		for k := range tokenDailySpend {
			if !strings.HasSuffix(k, suffix) {
				delete(tokenDailySpend, k)
			}
		}
	}
	runtimeMu.Unlock()
}

func setRuntimeTokenRequestsUsed(tokenID uint, val int) {
	runtimeMu.Lock()
	tokenRequestsUsed[tokenID] = val
	runtimeMu.Unlock()
}

func getRuntimeTokenRequestsUsed(tokenID uint, fallback int) int {
	runtimeMu.RLock()
	v, ok := tokenRequestsUsed[tokenID]
	runtimeMu.RUnlock()
	if ok {
		return v
	}
	return fallback
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneFloatPtr(f *float64) *float64 {
	if f == nil {
		return nil
	}
	cp := *f
	return &cp
}
