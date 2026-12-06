package pool

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestExtractPrefixFingerprintProtocolsAndGuards(t *testing.T) {
	// 1. Chat: Turn 1 -> Turn 2 -> Turn 3 produce identical prefix digest.
	chatT1 := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"system","content":"You are a Go code reviewer."},{"role":"user","content":"Review auth.go JWT validation logic."}]}`)
	chatT2 := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"system","content":"You are a Go code reviewer."},{"role":"user","content":"Review auth.go JWT validation logic."},{"role":"assistant","content":"Looks mostly solid."},{"role":"user","content":"Now check rate limiting."}]}`)
	d1, r1 := ExtractPrefixFingerprint(config.ProtocolChat, chatT1)
	d2, r2 := ExtractPrefixFingerprint(config.ProtocolChat, chatT2)
	if d1 == "" || r1 != "" || d2 != d1 || r2 != "" {
		t.Fatalf("expected stable chat prefix across turns, got (%q,%q) vs (%q,%q)", d1, r1, d2, r2)
	}

	// Same system prompt + different first user message => distinct digest.
	chatOther := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"system","content":"You are a Go code reviewer."},{"role":"user","content":"Write unit tests for store/routes.go."}]}`)
	dOther, _ := ExtractPrefixFingerprint(config.ProtocolChat, chatOther)
	if dOther == "" || dOther == d1 {
		t.Fatalf("expected different conversations with same system prompt to get distinct digests: %q vs %q", dOther, d1)
	}

	// 1b. Equivalent string vs single text block encodings produce the same digest,
	//     and empty system: [] does not abort fingerprinting.
	chatBlocks := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"system","content":[{"type":"text","text":"You are a Go code reviewer."}]},{"role":"user","content":[{"type":"text","text":"Review auth.go JWT validation logic."}]}]}`)
	dBlocks, rBlocks := ExtractPrefixFingerprint(config.ProtocolChat, chatBlocks)
	if dBlocks != d1 || rBlocks != "" {
		t.Fatalf("expected string and single text-block encodings to produce identical digest, got (%q,%q) vs %q", dBlocks, rBlocks, d1)
	}
	msgEmptySys := []byte(`{"model":"deepseek-v4.1-flash","system":[],"messages":[{"role":"user","content":"Explain SQLite WAL checkpoints."}]}`)
	msgNoSys := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"Explain SQLite WAL checkpoints."}]}`)
	me1, mer1 := ExtractPrefixFingerprint(config.ProtocolMessages, msgEmptySys)
	me2, mer2 := ExtractPrefixFingerprint(config.ProtocolMessages, msgNoSys)
	if me1 == "" || mer1 != "" || me1 != me2 || mer2 != "" {
		t.Fatalf("expected empty system array to match omitted system, got (%q,%q) vs (%q,%q)", me1, mer1, me2, mer2)
	}

	// 2. Messages: top-level system + first user text block stable across turns.
	msgT1 := []byte(`{"model":"deepseek-v4.1-flash","system":[{"type":"text","text":"System instruction"}],"messages":[{"role":"user","content":[{"type":"text","text":"Explain SQLite WAL checkpoints."}]}]}`)
	msgT2 := []byte(`{"model":"deepseek-v4.1-flash","system":[{"type":"text","text":"System instruction"}],"messages":[{"role":"user","content":[{"type":"text","text":"Explain SQLite WAL checkpoints."}]},{"role":"assistant","content":"WAL appends frames."},{"role":"user","content":"What about busy_timeout?"}]}`)
	m1, mr1 := ExtractPrefixFingerprint(config.ProtocolMessages, msgT1)
	m2, mr2 := ExtractPrefixFingerprint(config.ProtocolMessages, msgT2)
	if m1 == "" || mr1 != "" || m1 != m2 || mr2 != "" {
		t.Fatalf("expected stable messages prefix, got (%q,%q) vs (%q,%q)", m1, mr1, m2, mr2)
	}

	// 3. Responses: stateless instructions + input array stable; previous_response_id skipped.
	respT1 := []byte(`{"model":"deepseek-v4.1-flash","instructions":"Be concise.","input":[{"role":"user","content":[{"type":"input_text","text":"Audit Go HTTP transport timeouts."}]}]}`)
	respT2 := []byte(`{"model":"deepseek-v4.1-flash","instructions":"Be concise.","input":[{"role":"user","content":[{"type":"input_text","text":"Audit Go HTTP transport timeouts."}]},{"role":"assistant","content":[{"type":"output_text","text":"Checked."}]},{"role":"user","content":"What next?"}]}`)
	rp1, rpr1 := ExtractPrefixFingerprint(config.ProtocolResponses, respT1)
	rp2, rpr2 := ExtractPrefixFingerprint(config.ProtocolResponses, respT2)
	if rp1 == "" || rpr1 != "" || rp1 != rp2 || rpr2 != "" {
		t.Fatalf("expected stable responses prefix, got (%q,%q) vs (%q,%q)", rp1, rpr1, rp2, rpr2)
	}
	if dp, reason := ExtractPrefixFingerprint(config.ProtocolResponses, []byte(`{"previous_response_id":"resp_1","input":"Follow up question here"}`)); dp != "" || reason != "has_previous_response_id" {
		t.Fatalf("expected previous_response_id skipped, got (%q,%q)", dp, reason)
	}

	// 4. Guards: short greetings, unsupported multimodal blocks, unsupported protocols, >2MiB bodies.
	if d, reason := ExtractPrefixFingerprint(config.ProtocolChat, []byte(`{"messages":[{"role":"user","content":"hi"}]}`)); d != "" || reason != "short_or_missing_user" {
		t.Fatalf("expected short greeting skipped, got (%q,%q)", d, reason)
	}
	if d, reason := ExtractPrefixFingerprint(config.ProtocolChat, []byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"Analyze this screenshot"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAA"}}]}]}`)); d != "" || reason != "unsupported_user_block" {
		t.Fatalf("expected multimodal image_url block skipped, got (%q,%q)", d, reason)
	}
	if d, reason := ExtractPrefixFingerprint(config.ProtocolEmbeddings, chatT1); d != "" || reason != "unsupported_protocol" {
		t.Fatalf("expected embeddings skipped, got (%q,%q)", d, reason)
	}
	oversized := []byte(`{"messages":[{"role":"user","content":"` + strings.Repeat("a", MaxPrefixFingerprintBodyBytes+64) + `"}]}`)
	if d, reason := ExtractPrefixFingerprint(config.ProtocolChat, oversized); d != "" || reason != "body_too_large" {
		t.Fatalf("expected >2MiB body skipped, got (%q,%q)", d, reason)
	}
}

func TestPrefixAffinityIsolationFailoverAndStatefulSeparation(t *testing.T) {
	if err := store.InitForTest("file:pool_prefix_affinity?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = store.Close() }()

	k1, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-pfp-1", Weight: 1})
	k2, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-pfp-2", Weight: 1})

	p := NewPicker()

	// Seed an explicit stateful session in p.sessions and flood p.prefixAffinity to prove zero eviction cross-talk.
	explicitOpts := SessionPickOptions{
		TokenID:        1,
		ChannelOrGroup: "go",
		RouteID:        "deepseek-v4.1-flash",
		RawSessionID:   "explicit-sess-1",
	}
	p.BindSession(explicitOpts, k1.ID)
	for i := 0; i < 6000; i++ {
		p.BindSession(SessionPickOptions{
			TokenID:           1,
			ChannelOrGroup:    "go",
			RouteID:           "deepseek-v4.1-flash",
			PrefixFingerprint: fmt.Sprintf("flood-digest-%d", i),
		}, k2.ID)
	}
	explicitAttempts, _, err := p.ResolveSessionAttempts(explicitOpts)
	if err != nil || len(explicitAttempts) == 0 || explicitAttempts[0].ID != k1.ID {
		t.Fatalf("expected explicit session preserved after prefix cache flood, got %+v err=%v", explicitAttempts, err)
	}

	// Implicit prefix binds softly to k2 and sticks across repeated turns while preserving k1 as fallback.
	pfpOpts := SessionPickOptions{
		TokenID:           1,
		ChannelOrGroup:    "go",
		RouteID:           "deepseek-v4.1-flash",
		PrefixFingerprint: "conv-alpha-digest",
	}
	p.BindSession(pfpOpts, k2.ID)
	for i := 0; i < 5; i++ {
		attempts, hash, err := p.ResolveSessionAttempts(pfpOpts)
		if err != nil || hash == "" || len(attempts) != 2 || attempts[0].ID != k2.ID || attempts[1].ID != k1.ID {
			t.Fatalf("iter %d: expected soft pin [k2, k1], got (%+v, %q, %v)", i, attempts, hash, err)
		}
	}

	// Stateful request (thinking_signature) MUST ignore implicit prefix pin and keep strict single-candidate behavior.
	statefulWithPrefix := SessionPickOptions{
		TokenID:           1,
		ChannelOrGroup:    "go",
		RouteID:           "deepseek-v4.1-flash",
		PrefixFingerprint: "conv-alpha-digest",
		StatefulReason:    "thinking_signature",
	}
	stateAttempts, stateHash, err := p.ResolveSessionAttempts(statefulWithPrefix)
	if err != nil || stateHash != "" || len(stateAttempts) != 1 {
		t.Fatalf("expected stateful request to ignore implicit prefix and stay single-candidate, got (%+v, %q, %v)", stateAttempts, stateHash, err)
	}

	// When bound key k2 enters 429 cooldown, implicit prefix smoothly falls back to k1 (NEVER 409).
	snap := `{"quota":{"rolling":{"usagePercent":100,"resetInSec":300}}}`
	p.MarkFailureWithQuota(k2.ID, http.StatusTooManyRequests, []byte(`{"error":{"message":"rolling quota exceeded"}}`), snap)
	fallback, _, err := p.ResolveSessionAttempts(pfpOpts)
	if err != nil || len(fallback) != 1 || fallback[0].ID != k1.ID {
		t.Fatalf("expected seamless fallback to k1 when k2 is cooling down, got (%+v, %v)", fallback, err)
	}
	// Rebind after failover succeeds.
	p.BindSession(pfpOpts, k1.ID)
	p.ResetCooldown(k2.ID)
	afterRebind, _, err := p.ResolveSessionAttempts(pfpOpts)
	if err != nil || len(afterRebind) != 2 || afterRebind[0].ID != k1.ID {
		t.Fatalf("expected rebind to k1 after failover, got (%+v, %v)", afterRebind, err)
	}

	// Verify empty ChannelOrGroup normalizes consistently across BindSession and ResolveSessionAttempts.
	emptyGroupOpts := SessionPickOptions{
		TokenID:           2,
		ChannelOrGroup:    "",
		RouteID:           "deepseek-v4.1-flash",
		PrefixFingerprint: "empty-group-digest",
	}
	p.BindSession(emptyGroupOpts, k2.ID)
	egAttempts, _, err := p.ResolveSessionAttempts(emptyGroupOpts)
	if err != nil || len(egAttempts) < 2 || egAttempts[0].ID != k2.ID {
		t.Fatalf("expected empty ChannelOrGroup to normalize consistently across bind/resolve, got %+v err=%v", egAttempts, err)
	}

	// Verify prefix cache TTL expiry independently of explicit sessions.
	p.prefixAffinity = NewSessionAffinityCache(16, 50*time.Millisecond)
	now := time.Unix(1700000000, 0).UTC()
	p.prefixAffinity.nowFn = func() time.Time { return now }
	p.BindSession(pfpOpts, k2.ID)
	now = now.Add(60 * time.Millisecond)
	if _, ok := p.prefixAffinity.Get("pfp:" + func() string { _, h := prefixAffinityCacheKey(pfpOpts); return h }()); ok {
		t.Fatal("expected prefix affinity entry expired after TTL")
	}
}
