package pool

import (
	"net/http"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func setupTestDB(t *testing.T) {
	t.Helper()
	config.Load()
	if err := store.InitForTest(""); err != nil {
		t.Fatalf("init test db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
}

func mustCreateKey(t *testing.T, channel, keyGroup, val string, weight int) *store.Key {
	t.Helper()
	k, err := store.CreateKey(store.CreateKeyInput{
		Channel:  channel,
		KeyGroup: keyGroup,
		Value:    val,
		Weight:   weight,
	})
	if err != nil {
		t.Fatalf("CreateKey(%s): %v", val, err)
	}
	return k
}

func TestPicker_WeightedDistribution(t *testing.T) {
	setupTestDB(t)

	for _, w := range []int{1, 2, 3} {
		mustCreateKey(t, "go", "test", "key-"+string(rune('0'+w)), w)
	}

	p := NewPicker()
	counts := map[string]int{}
	for i := 0; i < 600; i++ {
		k, err := p.Pick("test")
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		counts[k.Value]++
	}

	if counts["key-1"] < 70 || counts["key-1"] > 130 {
		t.Errorf("key-1 (weight=1): got %d, want ~100", counts["key-1"])
	}
	if counts["key-2"] < 150 || counts["key-2"] > 250 {
		t.Errorf("key-2 (weight=2): got %d, want ~200", counts["key-2"])
	}
	if counts["key-3"] < 240 || counts["key-3"] > 360 {
		t.Errorf("key-3 (weight=3): got %d, want ~300", counts["key-3"])
	}
}

func TestPicker_CooldownSkipsKeys(t *testing.T) {
	setupTestDB(t)

	mustCreateKey(t, "go", "cd", "active-key", 1)
	k2 := mustCreateKey(t, "go", "cd", "cooldown-key", 1)
	future := time.Now().UTC().Add(10 * time.Minute)
	store.SetKeyFailure(k2.ID, 3, &future)

	p := NewPicker()
	for i := 0; i < 10; i++ {
		k, err := p.Pick("cd")
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if k.Value == "cooldown-key" {
			t.Errorf("pick %d: should skip cooled-down key", i)
		}
	}
}

func TestPicker_AllKeysInCooldown(t *testing.T) {
	setupTestDB(t)

	k := mustCreateKey(t, "go", "allcd", "only-key", 1)
	future := time.Now().UTC().Add(10 * time.Minute)
	store.SetKeyFailure(k.ID, 3, &future)

	p := NewPicker()
	if _, err := p.Pick("allcd"); err != ErrNoAvailableKey {
		t.Errorf("expected ErrNoAvailableKey, got %v", err)
	}
}

func TestPicker_NoKeysForGroup(t *testing.T) {
	setupTestDB(t)
	p := NewPicker()
	if _, err := p.Pick("nonexistent"); err != ErrNoAvailableKey {
		t.Errorf("expected ErrNoAvailableKey, got %v", err)
	}
}

func TestPicker_DisabledKeysSkipped(t *testing.T) {
	setupTestDB(t)

	k1 := mustCreateKey(t, "go", "dis", "disabled-key", 1)
	mustCreateKey(t, "go", "dis", "enabled-key", 1)
	disabled := false
	if _, err := store.UpdateKey(k1.ID, store.UpdateKeyInput{Enabled: &disabled}); err != nil {
		t.Fatalf("UpdateKey disable failed: %v", err)
	}

	p := NewPicker()
	for i := 0; i < 5; i++ {
		k, err := p.Pick("dis")
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if k.Value == "disabled-key" {
			t.Errorf("pick %d: should skip disabled key", i)
		}
	}
}

func TestMarkFailure_ExponentialBackoff(t *testing.T) {
	setupTestDB(t)
	k := mustCreateKey(t, "go", "fb", "fail-key", 1)

	p := NewPicker()
	p.MarkFailure(k.ID)
	p.MarkFailure(k.ID)
	p.MarkFailure(k.ID)

	updated, _ := store.GetKeyByID(k.ID)
	if updated.FailCount != 3 || updated.CooldownUntil == nil {
		t.Fatalf("expected fail_count=3 and cooldown_until set, got %+v", updated)
	}

	p.MarkFailure(k.ID)
	updated, _ = store.GetKeyByID(k.ID)
	if updated.FailCount != 4 {
		t.Errorf("fail_count: got %d, want 4", updated.FailCount)
	}
}

func TestMarkSuccess_And_ResetCooldown(t *testing.T) {
	setupTestDB(t)
	k := mustCreateKey(t, "go", "rec", "recover-key", 1)
	future := time.Now().UTC().Add(5 * time.Minute)
	store.SetKeyFailure(k.ID, 5, &future)

	p := NewPicker()
	p.MarkSuccess(k.ID)

	updated, _ := store.GetKeyByID(k.ID)
	if updated.FailCount != 0 || updated.CooldownUntil != nil {
		t.Fatalf("expected reset after MarkSuccess, got %+v", updated)
	}

	store.SetKeyFailure(k.ID, 10, &future)
	p.ResetCooldown(k.ID)
	updated, _ = store.GetKeyByID(k.ID)
	if updated.FailCount != 0 || updated.CooldownUntil != nil {
		t.Fatalf("expected reset after ResetCooldown, got %+v", updated)
	}
}

func TestMarkFailureWithQuota429LatestBlockingWindowAndScope(t *testing.T) {
	setupTestDB(t)
	snapshot := `{"quota":{"rolling":{"usagePercent":100,"resetInSec":120},"weekly":{"usagePercent":100,"resetInSec":3600},"monthly":{"usagePercent":40,"resetInSec":7200}}}`
	k1, err := store.CreateKey(store.CreateKeyInput{Channel: "go", QuotaScope: "ws-shared", Value: "quota-key-1"})
	if err != nil {
		t.Fatal(err)
	}
	k2, err := store.CreateKey(store.CreateKeyInput{Channel: "go", QuotaScope: "ws-shared", Value: "quota-key-2"})
	if err != nil {
		t.Fatal(err)
	}

	p := NewPicker()
	before := time.Now().UTC()
	p.MarkFailureWithQuota(k1.ID, http.StatusTooManyRequests, []byte(`{"error":{"message":"rolling quota exceeded"}}`), snapshot)

	updated1, _ := store.GetKeyByID(k1.ID)
	if updated1.CooldownUntil == nil {
		t.Fatal("cooldown_until should be set")
	}
	// Latest blocking window (weekly=100%, 3600s) wins over rolling 120s.
	if got := updated1.CooldownUntil.Sub(before); got < 3590*time.Second || got > 3610*time.Second {
		t.Fatalf("cooldown=%s, want ~3600s", got)
	}

	// Sibling key in same quota_scope is co-cooled.
	updated2, _ := store.GetKeyByID(k2.ID)
	if updated2.CooldownUntil == nil {
		t.Fatal("expected sibling key in shared quota_scope cooled down")
	}
}

func TestMarkFailureWithQuotaNonCooldownStatusesNeverCooldown(t *testing.T) {
	setupTestDB(t)
	k := mustCreateKey(t, "go", "quota", "noncooldown-key", 1)

	p := NewPicker()
	for i := 0; i < 3; i++ {
		p.MarkFailureWithQuota(k.ID, http.StatusBadGateway, nil, "")
	}
	updated, _ := store.GetKeyByID(k.ID)
	if updated.FailCount != 3 || updated.CooldownUntil != nil {
		t.Fatalf("502 failures must not set cooldown: %+v", updated)
	}
	p.MarkFailureWithQuota(k.ID, http.StatusForbidden, nil, "")
	updated, _ = store.GetKeyByID(k.ID)
	if updated.CooldownUntil != nil {
		t.Fatalf("403 must not blindly cooldown: %+v", updated)
	}
}

func TestPickAttemptsOrderAndUsageCount(t *testing.T) {
	setupTestDB(t)
	mustCreateKey(t, "go", "attempts", "attempt-key-1", 1)
	mustCreateKey(t, "go", "attempts", "attempt-key-2", 1)
	mustCreateKey(t, "go", "attempts", "attempt-key-3", 1)

	p := NewPicker()
	first, err := p.PickAttempts("attempts")
	if err != nil {
		t.Fatalf("PickAttempts: %v", err)
	}
	second, err := p.PickAttempts("attempts")
	if err != nil {
		t.Fatalf("PickAttempts second: %v", err)
	}
	if len(first) != 3 || first[0].Value != "attempt-key-1" || second[0].Value != "attempt-key-2" {
		t.Fatalf("unexpected PickAttempts rotation: %s -> %s", first[0].Value, second[0].Value)
	}

	_, _ = p.Pick("attempts")
	updated, _ := store.GetKeyByID(first[2].ID)
	if updated.UsageCount != 1 {
		t.Errorf("usage_count = %d, want 1", updated.UsageCount)
	}
}

func TestMarkFailurePreservesLongerScopeCooldown(t *testing.T) {
	setupTestDB(t)
	k, err := store.CreateKey(store.CreateKeyInput{Channel: "go", QuotaScope: "ws-preserve", Value: "preserve-key"})
	if err != nil {
		t.Fatal(err)
	}
	longUntil := time.Now().UTC().Add(time.Hour)
	store.CooldownQuotaScope("go", "ws-preserve", longUntil, "weekly quota exhausted")

	p := NewPicker()
	// Below-threshold MarkFailure (fail_count=1) must NOT clear the active scope cooldown.
	p.MarkFailure(k.ID)
	after1, _ := store.GetKeyByID(k.ID)
	if after1.FailCount != 1 || after1.CooldownUntil == nil || after1.CooldownUntil.Before(longUntil.Add(-time.Second)) {
		t.Fatalf("below-threshold MarkFailure wiped or shortened scope cooldown: %+v", after1)
	}

	// Above-threshold MarkFailure (30s backoff) must NOT shorten the 1h scope cooldown either.
	p.MarkFailure(k.ID)
	p.MarkFailure(k.ID)
	after3, _ := store.GetKeyByID(k.ID)
	if after3.FailCount != 3 || after3.CooldownUntil == nil || after3.CooldownUntil.Before(longUntil.Add(-time.Second)) {
		t.Fatalf("shorter exponential backoff shortened active scope cooldown: %+v", after3)
	}
}
