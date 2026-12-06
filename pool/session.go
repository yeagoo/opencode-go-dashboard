package pool

import (
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/internal/security"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

// ErrStateLockedKeyUnavailable is returned when a stateful conversation (using
// previous_response_id or Anthropic thinking.signature/redacted_thinking) is bound to
// a key that is no longer available or healthy; migrating silently to another key is unsafe.
var ErrStateLockedKeyUnavailable = errors.New("state-locked upstream key unavailable")

const numAffinityShards = 16

type affinityEntry struct {
	key       string
	keyID     uint
	expiresAt time.Time
}

type lruShard struct {
	mu      sync.Mutex
	capacity int
	ll      *list.List
	items   map[string]*list.Element
}

// SessionAffinityCache is a bounded, sharded LRU cache with sliding TTL for
// binding explicit client sessions and stateful response IDs to upstream keys.
type SessionAffinityCache struct {
	shards [numAffinityShards]*lruShard
	ttl    time.Duration
	nowFn  func() time.Time
}

// NewSessionAffinityCache builds a bounded sharded LRU cache (default 10k entries, 30m TTL).
func NewSessionAffinityCache(maxEntries int, ttl time.Duration) *SessionAffinityCache {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	perShard := (maxEntries + numAffinityShards - 1) / numAffinityShards
	if perShard < 1 {
		perShard = 1
	}
	c := &SessionAffinityCache{
		ttl:   ttl,
		nowFn: func() time.Time { return time.Now().UTC() },
	}
	for i := range c.shards {
		c.shards[i] = &lruShard{
			capacity: perShard,
			ll:       list.New(),
			items:    make(map[string]*list.Element),
		}
	}
	return c
}

func (c *SessionAffinityCache) shardFor(key string) *lruShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return c.shards[h.Sum32()%numAffinityShards]
}

// Get returns the bound keyID if present and unexpired, extending its sliding TTL.
func (c *SessionAffinityCache) Get(key string) (uint, bool) {
	if c == nil || key == "" {
		return 0, false
	}
	s := c.shardFor(key)
	now := c.nowFn()
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.items[key]
	if !ok {
		return 0, false
	}
	ent := el.Value.(*affinityEntry)
	if !ent.expiresAt.After(now) {
		s.ll.Remove(el)
		delete(s.items, key)
		return 0, false
	}
	ent.expiresAt = now.Add(c.ttl)
	s.ll.MoveToFront(el)
	return ent.keyID, true
}

// Set binds key -> keyID with a fresh sliding TTL, evicting the oldest entry if full.
func (c *SessionAffinityCache) Set(key string, keyID uint) {
	if c == nil || key == "" || keyID == 0 {
		return
	}
	s := c.shardFor(key)
	now := c.nowFn()
	exp := now.Add(c.ttl)
	s.mu.Lock()
	defer s.mu.Unlock()

	if el, ok := s.items[key]; ok {
		ent := el.Value.(*affinityEntry)
		ent.keyID = keyID
		ent.expiresAt = exp
		s.ll.MoveToFront(el)
		return
	}
	// Evict any expired entries at tail first, then LRU until under capacity.
	for s.ll.Len() >= s.capacity {
		tail := s.ll.Back()
		if tail == nil {
			break
		}
		te := tail.Value.(*affinityEntry)
		s.ll.Remove(tail)
		delete(s.items, te.key)
	}
	el := s.ll.PushFront(&affinityEntry{key: key, keyID: keyID, expiresAt: exp})
	s.items[key] = el
}

// Len returns total active (including unpurged expired) entries across shards.
func (c *SessionAffinityCache) Len() int {
	if c == nil {
		return 0
	}
	total := 0
	for _, s := range c.shards {
		s.mu.Lock()
		total += s.ll.Len()
		s.mu.Unlock()
	}
	return total
}

// SessionPickOptions controls affinity lookup and state-locking during key selection.
type SessionPickOptions struct {
	TokenID            uint
	ChannelOrGroup     string
	RouteID            string
	RawSessionID       string
	PrefixFingerprint  string // implicit conversation prefix digest (soft affinity only, never stateful hard-lock)
	PreviousResponseID string
	StatefulReason     string // "previous_response_id" | "thinking_signature" | "redacted_thinking" | ""
}

// ExtractClientSessionID inspects explicit session headers and prompt_cache_key.
// It deliberately NEVER synthesizes a fallback session from (tokenID, model).
func ExtractClientSessionID(headers http.Header, rawBody []byte) (sessionID, source string) {
	for _, h := range []string{"x-opencode-session", "x-session-id", "anthropic-session-id", "x-claude-session"} {
		if v := strings.TrimSpace(headers.Get(h)); v != "" {
			return v, strings.ToLower(h)
		}
	}
	if len(rawBody) > 0 {
		var probe struct {
			PromptCacheKey string `json:"prompt_cache_key"`
		}
		if json.Unmarshal(rawBody, &probe) == nil {
			if k := strings.TrimSpace(probe.PromptCacheKey); k != "" {
				return k, "prompt_cache_key"
			}
		}
	}
	return "", ""
}

func sessionCacheKey(opts SessionPickOptions) (hashKey string, displayHash string) {
	if strings.TrimSpace(opts.RawSessionID) == "" {
		return "", ""
	}
	h := security.HashSession(opts.TokenID, opts.RawSessionID, opts.RouteID, opts.ChannelOrGroup)
	return "sess:" + h, h
}

func responseIDCacheKey(tokenID uint, channelOrGroup, responseID string) string {
	id := strings.TrimSpace(responseID)
	if id == "" {
		return ""
	}
	return "resp:" + security.HashSession(tokenID, id, "responses", channelOrGroup)
}

func prefixAffinityCacheKey(opts SessionPickOptions) (hashKey string, displayHash string) {
	if strings.TrimSpace(opts.PrefixFingerprint) == "" {
		return "", ""
	}
	h, ok := security.HashPrefixAffinity(opts.TokenID, opts.RouteID, opts.ChannelOrGroup, opts.PrefixFingerprint)
	if !ok || h == "" {
		return "", ""
	}
	return "pfp:" + h, h
}

func normalizeSessionGroup(group string) string {
	group = strings.TrimSpace(group)
	if group == "" {
		return "go"
	}
	return group
}

// ResolveSessionAttempts returns candidate keys ordered by session affinity, enforcing
// strict key state-locking whenever StatefulReason is non-empty (or previous_response_id is set).
// Implicit prefix fingerprints are strictly soft-affinity hints stored in an isolated cache
// and are NEVER consulted or bound for stateful requests.
func (p *Picker) ResolveSessionAttempts(opts SessionPickOptions) (attempts []store.Key, sessionHash string, err error) {
	if p == nil {
		return nil, "", ErrNoAvailableKey
	}
	group := normalizeSessionGroup(opts.ChannelOrGroup)
	opts.ChannelOrGroup = group

	sKey, sessHash := sessionCacheKey(opts)
	rKey := responseIDCacheKey(opts.TokenID, group, opts.PreviousResponseID)
	stateful := strings.TrimSpace(opts.StatefulReason) != "" || strings.TrimSpace(opts.PreviousResponseID) != ""

	var pinnedID uint
	hasPinned := false
	if p.sessions != nil {
		if rKey != "" {
			if id, ok := p.sessions.Get(rKey); ok {
				pinnedID = id
				hasPinned = true
			}
		}
		if !hasPinned && sKey != "" {
			if id, ok := p.sessions.Get(sKey); ok {
				pinnedID = id
				hasPinned = true
			}
		}
	}

	var prefixPinnedID uint
	hasPrefixPin := false
	if !hasPinned && !stateful && sKey == "" && rKey == "" {
		if pKey, pHash := prefixAffinityCacheKey(opts); pKey != "" {
			sessHash = pHash
			if p.prefixAffinity != nil {
				if id, ok := p.prefixAffinity.Get(pKey); ok {
					prefixPinnedID = id
					hasPrefixPin = true
				}
			}
		}
	}

	candidates, pickErr := p.PickAttempts(group)
	if hasPinned {
		for idx, k := range candidates {
			if k.ID == pinnedID {
				if stateful {
					// Hard state-lock: ONLY try the pinned key (no silent failover to other keys).
					return []store.Key{k}, sessHash, nil
				}
				// Soft affinity with anti-flapping: move healthy pinned key to front while keeping fallbacks.
				return moveCandidateFirst(candidates, idx), sessHash, nil
			}
		}
		// Pinned key is absent, disabled, or cooling down.
		if stateful {
			return nil, sessHash, fmt.Errorf("%w (%s): pinned key %d is unavailable",
				ErrStateLockedKeyUnavailable, opts.StatefulReason, pinnedID)
		}
	}

	if pickErr != nil {
		return nil, sessHash, pickErr
	}

	if hasPrefixPin {
		for idx, k := range candidates {
			if k.ID == prefixPinnedID {
				return moveCandidateFirst(candidates, idx), sessHash, nil
			}
		}
	}

	// If stateful conversation starts without a prior pin (e.g. previous_response_id on
	// first gateway hit or resumed thinking.signature thread), do NOT failover silently
	// across multiple credentials; stick to the first picked candidate only.
	if stateful && len(candidates) > 1 {
		return candidates[:1], sessHash, nil
	}
	return candidates, sessHash, nil
}

// BindSession records a successful/active key affinity for the session and response ID,
// or updates the isolated prefix-affinity cache for stateless implicit-prefix calls.
func (p *Picker) BindSession(opts SessionPickOptions, keyID uint) {
	if p == nil || keyID == 0 {
		return
	}
	opts.ChannelOrGroup = normalizeSessionGroup(opts.ChannelOrGroup)
	sKey, _ := sessionCacheKey(opts)
	rKey := responseIDCacheKey(opts.TokenID, opts.ChannelOrGroup, opts.PreviousResponseID)
	if p.sessions != nil {
		if sKey != "" {
			p.sessions.Set(sKey, keyID)
		}
		if rKey != "" {
			p.sessions.Set(rKey, keyID)
		}
	}
	stateful := strings.TrimSpace(opts.StatefulReason) != "" || strings.TrimSpace(opts.PreviousResponseID) != ""
	if p.prefixAffinity != nil && !stateful && sKey == "" && rKey == "" {
		if pKey, _ := prefixAffinityCacheKey(opts); pKey != "" {
			p.prefixAffinity.Set(pKey, keyID)
		}
	}
}

// BindResponseID records response_id -> keyID affinity after a /v1/responses reply completes.
func (p *Picker) BindResponseID(tokenID uint, channelOrGroup, responseID string, keyID uint) {
	if p == nil || p.sessions == nil || keyID == 0 {
		return
	}
	if rKey := responseIDCacheKey(tokenID, normalizeSessionGroup(channelOrGroup), responseID); rKey != "" {
		p.sessions.Set(rKey, keyID)
	}
}

func moveCandidateFirst(candidates []store.Key, idx int) []store.Key {
	if idx <= 0 || idx >= len(candidates) {
		return candidates
	}
	reordered := make([]store.Key, 0, len(candidates))
	reordered = append(reordered, candidates[idx])
	reordered = append(reordered, candidates[:idx]...)
	reordered = append(reordered, candidates[idx+1:]...)
	return reordered
}
