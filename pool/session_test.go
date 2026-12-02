package pool

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestSessionAffinityNoFallbackWhenMissingAndBoundedLRU(t *testing.T) {
	if err := store.InitForTest("file:pool_session_lru?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}

	k1, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-sess-1", Weight: 1})
	if err != nil {
		t.Fatalf("seed k1: %v", err)
	}
	k2, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-sess-2", Weight: 1})
	if err != nil {
		t.Fatalf("seed k2: %v", err)
	}

	// 1. Without session headers or prompt_cache_key, parallel calls do NOT stick to one key.
	hdrs := http.Header{}
	if sid, _ := ExtractClientSessionID(hdrs, []byte(`{"model":"m"}`)); sid != "" {
		t.Fatalf("expected empty session ID without explicit header/cache key, got %q", sid)
	}

	p := NewPicker()
	seenFirst := map[uint]bool{}
	for i := 0; i < 6; i++ {
		attempts, hash, err := p.ResolveSessionAttempts(SessionPickOptions{
			TokenID:        1,
			ChannelOrGroup: "go",
			RouteID:        "glm-5",
		})
		if err != nil || hash != "" || len(attempts) != 2 {
			t.Fatalf("unexpected non-session pick: (%#v, %q, %v)", attempts, hash, err)
		}
		seenFirst[attempts[0].ID] = true
	}
	if !seenFirst[k1.ID] || !seenFirst[k2.ID] {
		t.Fatalf("expected round-robin across both keys when no session header is present, saw %#v", seenFirst)
	}

	// 2. Bounded LRU capacity and TTL expiration
	cache := NewSessionAffinityCache(32, 50*time.Millisecond)
	now := time.Unix(1700000000, 0).UTC()
	cache.nowFn = func() time.Time { return now }
	for i := 0; i < 100; i++ {
		cache.Set(fmt.Sprintf("k-%d", i), uint(i+1))
	}
	if cache.Len() > 32 {
		t.Fatalf("LRU cache exceeded bound: len=%d > 32", cache.Len())
	}
	cache.Set("ttl-key", 99)
	if got, ok := cache.Get("ttl-key"); !ok || got != 99 {
		t.Fatalf("expected hit before TTL, got (%d, %v)", got, ok)
	}
	now = now.Add(60 * time.Millisecond)
	if _, ok := cache.Get("ttl-key"); ok {
		t.Fatalf("expected entry to expire past TTL")
	}
}

func TestSessionAffinityAntiFlappingAndHardStateLock(t *testing.T) {
	if err := store.InitForTest("file:pool_session_lock?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}

	k1, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-lock-1", Weight: 1})
	k2, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-lock-2", Weight: 1})

	p := NewPicker()
	opts := SessionPickOptions{
		TokenID:        7,
		ChannelOrGroup: "go",
		RouteID:        "claude-opus",
		RawSessionID:   "opencode-sess-xyz",
	}
	p.BindSession(opts, k2.ID)

	// Even with repeated WRR calls, pinned key k2 remains first (anti-flapping).
	for i := 0; i < 5; i++ {
		attempts, hash, err := p.ResolveSessionAttempts(opts)
		if err != nil || hash == "" || len(attempts) != 2 || attempts[0].ID != k2.ID {
			t.Fatalf("iter %d: expected k2 (%d) pinned first, got %#v (err=%v)", i, k2.ID, attempts, err)
		}
	}

	// Single non-cooldown failure (threshold=3) MUST NOT cause soft affinity flapping.
	p.MarkFailure(k2.ID)
	attempts, _, err := p.ResolveSessionAttempts(opts)
	if err != nil || attempts[0].ID != k2.ID {
		t.Fatalf("expected k2 still pinned after 1 non-cooldown failure, got %#v (err=%v)", attempts, err)
	}

	// Hard state-lock (thinking.signature / previous_response_id) returns ONLY pinned key.
	stateOpts := SessionPickOptions{
		TokenID:            7,
		ChannelOrGroup:     "go",
		RouteID:            "claude-opus",
		RawSessionID:       "opencode-sess-xyz",
		PreviousResponseID: "resp_prev_1",
		StatefulReason:     "previous_response_id",
	}
	p.BindResponseID(7, "go", "resp_prev_1", k2.ID)
	stateAttempts, _, err := p.ResolveSessionAttempts(stateOpts)
	if err != nil || len(stateAttempts) != 1 || stateAttempts[0].ID != k2.ID {
		t.Fatalf("expected single locked key k2 (%d), got %#v (err=%v)", k2.ID, stateAttempts, err)
	}

	// Put k2 into cooldown (official 429 quota snapshot):
	//  - Soft affinity gracefully falls back to k1.
	//  - Hard state-lock MUST reject with ErrStateLockedKeyUnavailable (no silent migration!).
	snap := `{"quota":{"rolling":{"usagePercent":100,"resetInSec":300}}}`
	p.MarkFailureWithQuota(k2.ID, http.StatusTooManyRequests, []byte(`{"error":{"message":"rolling quota exceeded"}}`), snap)
	softFallback, _, err := p.ResolveSessionAttempts(opts)
	if err != nil || len(softFallback) != 1 || softFallback[0].ID != k1.ID {
		t.Fatalf("expected soft affinity fallback to k1 (%d), got %#v (err=%v)", k1.ID, softFallback, err)
	}
	if _, _, err := p.ResolveSessionAttempts(stateOpts); !errors.Is(err, ErrStateLockedKeyUnavailable) {
		t.Fatalf("expected ErrStateLockedKeyUnavailable when locked key cools down, got %v", err)
	}
}
