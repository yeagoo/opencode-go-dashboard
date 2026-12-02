package api

import (
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestRateLimiter_UnlimitedToken(t *testing.T) {
	rl := newRateLimiter()
	tok := &store.Token{ID: 1, RateLimitRPM: 0}
	for i := 0; i < 1000; i++ {
		if !rl.allow(tok) {
			t.Fatalf("unlimited token should never be rate-limited (iteration %d)", i)
		}
	}
}

func TestRateLimiter_LimitedAndDynamicRPMUpdate(t *testing.T) {
	rl := newRateLimiter()
	tok := &store.Token{ID: 2, RateLimitRPM: 3}

	for i := 0; i < 3; i++ {
		if !rl.allow(tok) {
			t.Fatalf("request %d should be allowed", i)
		}
	}
	if rl.allow(tok) {
		t.Fatal("4th request should be denied at limit 3")
	}

	// Updating token RPM limit dynamically takes effect immediately.
	tok.RateLimitRPM = 5
	if !rl.allow(tok) || !rl.allow(tok) {
		t.Fatal("expected updated RPM limit=5 to permit 2 more requests immediately")
	}
	if rl.allow(tok) {
		t.Fatal("6th request should be denied at limit 5")
	}
}

func TestRateLimiter_DifferentTokensIndependent(t *testing.T) {
	rl := newRateLimiter()
	tok1 := &store.Token{ID: 10, RateLimitRPM: 2}
	tok2 := &store.Token{ID: 11, RateLimitRPM: 2}

	rl.allow(tok1)
	rl.allow(tok1)
	if rl.allow(tok1) {
		t.Fatal("tok1 should be exhausted")
	}
	if !rl.allow(tok2) || !rl.allow(tok2) {
		t.Fatal("tok2 should not be affected by tok1")
	}
	if rl.allow(tok2) {
		t.Fatal("tok2 should be exhausted")
	}
}

func TestRateLimiter_SlidingWindowEvictionAndBound(t *testing.T) {
	l := NewSlidingWindowLimiter(time.Minute)
	old := time.Now().Add(-2 * time.Minute)
	l.lastSweepAt = old
	l.windows["stale"] = &slidingWindow{
		timestamps: []time.Time{old},
		lastSeen:   old,
	}
	if !l.Allow("fresh", 1) {
		t.Fatal("fresh key should be allowed")
	}
	l.mu.Lock()
	_, staleExists := l.windows["stale"]
	l.mu.Unlock()
	if staleExists {
		t.Fatal("expected stale window evicted during sweep")
	}
}
