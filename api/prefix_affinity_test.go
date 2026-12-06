package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestAutoPrefixSessionAffinityAndStatefulChannelLock(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var (
		mu              sync.Mutex
		seenGoAuths     []string
		seenGoSessions  []string
		seenGoHeaders   []http.Header
		failAuthWith429 string
		failGoWith500   bool
		ollamaHits      int
	)
	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth := r.Header.Get("Authorization")
		sess := r.Header.Get("x-opencode-session")
		seenGoAuths = append(seenGoAuths, auth)
		seenGoSessions = append(seenGoSessions, sess)
		seenGoHeaders = append(seenGoHeaders, r.Header.Clone())
		do429 := failAuthWith429 != "" && auth == failAuthWith429
		do500 := failGoWith500
		mu.Unlock()

		if do429 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rolling quota exceeded"}}`))
			return
		}
		if do500 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"upstream internal error"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-pfp","object":"chat.completion","model":"deepseek-v4.1-flash","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
	}))
	defer goSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ollamaHits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"deepseek-v4.1-flash","message":{"role":"assistant","content":"ollama-ok"},"done":true}`))
	}))
	defer ollamaSrv.Close()

	prevCfg := *config.Get()
	nextCfg := prevCfg
	nextCfg.GoBaseURL = goSrv.URL
	nextCfg.OllamaBaseURL = ollamaSrv.URL
	nextCfg.AllowPrivateUpstreamHosts = "127.0.0.1"
	nextCfg.AllowInsecureUpstreamHTTP = true
	nextCfg.AutoPrefixSessionAffinity = true
	nextCfg.InjectPrefixOpenCodeSession = true
	config.ResetForTest(&nextCfg)
	defer config.ResetForTest(&prevCfg)

	if err := store.InitForTest("file:api_prefix_affinity?mode=memory&cache=shared"); err != nil {
		t.Fatalf("InitForTest: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-go-key-1", Weight: 1}); err != nil {
		t.Fatalf("seed go key 1: %v", err)
	}
	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-go-key-2", Weight: 1}); err != nil {
		t.Fatalf("seed go key 2: %v", err)
	}
	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "ollama", Value: "sk-ollama-key-1", Weight: 1}); err != nil {
		t.Fatalf("seed ollama key: %v", err)
	}

	_, rawTok, err := store.CreateToken(store.CreateTokenInput{Name: "pfp-client"})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	config.ReplaceModels([]config.ModelRoute{
		{
			ID:        "deepseek-v4.1-flash",
			Name:      "DeepSeek V4.1 Flash",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
			Protocol:  config.ProtocolChat,
			RealModel: "deepseek-v4.1-flash",
			Group:     "go",
			Targets: map[config.Upstream]config.UpstreamTarget{
				config.UpstreamGo: {
					RealModel: "deepseek-v4.1-flash",
					Protocol:  config.ProtocolChat,
					Group:     "go",
					BaseURL:   goSrv.URL + "/openai/v1",
					Endpoints: map[string]config.TargetEndpoint{
						"chat-completions": {Protocol: config.ProtocolChat, BaseURL: goSrv.URL + "/openai/v1"},
					},
				},
				config.UpstreamOllama: {
					RealModel: "deepseek-v4.1-flash",
					Protocol:  config.ProtocolChat,
					Group:     "ollama",
					BaseURL:   ollamaSrv.URL,
				},
			},
			Status: config.ModelStatusPtr(config.ModelStatusEnabled),
		},
	})

	picker := pool.NewPicker()
	r := NewRouter(picker)

	post := func(path string, body map[string]any, headers map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+rawTok)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Multi-turn conversation A without x-opencode-session sticks to the same Go key across turns,
	//    sends the same stable pfp-<hash> x-opencode-session to satisfy OpenCode Go's session requirement,
	//    and strips all Cloudflare / reverse-proxy ingress headers.
	convATurn1 := map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []map[string]any{
			{"role": "system", "content": "Shared coding assistant system prompt."},
			{"role": "user", "content": "Refactor session affinity in pool/session.go"},
		},
	}
	convATurn2 := map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []map[string]any{
			{"role": "system", "content": "Shared coding assistant system prompt."},
			{"role": "user", "content": "Refactor session affinity in pool/session.go"},
			{"role": "assistant", "content": "Done."},
			{"role": "user", "content": "Now add unit tests."},
		},
	}
	convATurn3 := map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []map[string]any{
			{"role": "system", "content": "Shared coding assistant system prompt."},
			{"role": "user", "content": "Refactor session affinity in pool/session.go"},
			{"role": "assistant", "content": "Done."},
			{"role": "user", "content": "Now add unit tests."},
			{"role": "assistant", "content": "Tests added."},
			{"role": "user", "content": "Check race detector."},
		},
	}
	cfIngressHeaders := map[string]string{
		"Cf-Ray":                  "a65c4ef62abe1476-LAX",
		"Cf-Connecting-Ip":        "203.0.113.10",
		"Cf-Visitor":              `{"scheme":"https"}`,
		"Cf-Access-Jwt-Assertion": "secret.cf.jwt",
		"Cdn-Loop":                "cloudflare; loops=1",
		"X-Forwarded-For":         "203.0.113.10",
		"X-Forwarded-Proto":       "https",
		"X-Real-Ip":               "203.0.113.10",
	}
	for idx, body := range []map[string]any{convATurn1, convATurn2, convATurn3} {
		if w := post("/v1/chat/completions", body, cfIngressHeaders); w.Code != http.StatusOK {
			t.Fatalf("convA turn %d status=%d body=%s", idx+1, w.Code, w.Body.String())
		}
	}

	mu.Lock()
	if len(seenGoAuths) != 3 || seenGoAuths[0] != seenGoAuths[1] || seenGoAuths[1] != seenGoAuths[2] {
		t.Fatalf("expected convA turns 1..3 to stick to the same Go key, got %v", seenGoAuths)
	}
	convAKey := seenGoAuths[0]
	if len(seenGoSessions[0]) != len("pfp-")+32 || seenGoSessions[0][:4] != "pfp-" ||
		seenGoSessions[0] != seenGoSessions[1] || seenGoSessions[1] != seenGoSessions[2] {
		t.Fatalf("expected stable pfp-<hash> x-opencode-session across convA turns, got %v", seenGoSessions)
	}
	for i, h := range seenGoHeaders {
		for _, forbidden := range []string{"Cf-Ray", "Cf-Connecting-Ip", "Cf-Visitor", "Cf-Access-Jwt-Assertion", "Cdn-Loop", "X-Forwarded-For", "X-Forwarded-Proto", "X-Real-Ip"} {
			if got := h.Get(forbidden); got != "" {
				t.Fatalf("turn %d leaked ingress proxy header %s=%q to upstream", i+1, forbidden, got)
			}
		}
	}
	mu.Unlock()

	// 2. New conversation B (same system prompt, different first user) round-robins to the OTHER Go key.
	convB := map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []map[string]any{
			{"role": "system", "content": "Shared coding assistant system prompt."},
			{"role": "user", "content": "Audit Cloudflare Access JWT verifier in cfaccess.go"},
		},
	}
	if w := post("/v1/chat/completions", convB, nil); w.Code != http.StatusOK {
		t.Fatalf("convB status=%d body=%s", w.Code, w.Body.String())
	}
	mu.Lock()
	convBKey := seenGoAuths[len(seenGoAuths)-1]
	mu.Unlock()
	if convBKey == convAKey {
		t.Fatalf("expected new conversation B to round-robin onto the other key (%s), both got %s", convAKey, convBKey)
	}

	// 3. Bound key returning 429 triggers seamless failover to the other Go key (200 OK, NOT 409).
	mu.Lock()
	failAuthWith429 = convAKey
	mu.Unlock()
	if w := post("/v1/chat/completions", convATurn3, nil); w.Code != http.StatusOK {
		t.Fatalf("expected seamless 429 failover for implicit prefix affinity, got status=%d body=%s", w.Code, w.Body.String())
	}
	mu.Lock()
	failAuthWith429 = ""
	afterFailoverKey := seenGoAuths[len(seenGoAuths)-1]
	mu.Unlock()
	if afterFailoverKey == convAKey {
		t.Fatalf("expected failover to switch away from 429 key %s", convAKey)
	}

	// 4. Client-provided x-session-id is preserved without adding a conflicting x-opencode-session.
	if w := post("/v1/chat/completions", convB, map[string]string{"x-session-id": "client-native-sess"}); w.Code != http.StatusOK {
		t.Fatalf("convB with x-session-id status=%d", w.Code)
	}
	mu.Lock()
	lastHdr := seenGoHeaders[len(seenGoHeaders)-1]
	mu.Unlock()
	if lastHdr.Get("x-session-id") != "client-native-sess" || lastHdr.Get("x-opencode-session") != "" {
		t.Fatalf("expected x-session-id preserved without duplicate x-opencode-session, got x-session-id=%q x-opencode-session=%q",
			lastHdr.Get("x-session-id"), lastHdr.Get("x-opencode-session"))
	}

	// 5. Stateful Messages request (thinking.signature) failing on Go (500) MUST NOT cross-channel failover to Ollama.
	mu.Lock()
	failGoWith500 = true
	ollamaHits = 0
	mu.Unlock()
	statefulMsg := map[string]any{
		"model":      "deepseek-v4.1-flash",
		"max_tokens": 64,
		"messages": []map[string]any{
			{"role": "user", "content": "Analyze this multi-turn reasoning trace."},
			{"role": "assistant", "content": []map[string]any{
				{"type": "thinking", "thinking": "step 1", "signature": "sig-opaque-123"},
				{"type": "text", "text": "answer 1"},
			}},
			{"role": "user", "content": "Continue."},
		},
	}
	stateW := post("/v1/messages", statefulMsg, nil)
	if stateW.Code != http.StatusInternalServerError {
		t.Fatalf("expected stateful Messages error returned without cross-channel fallback, got status=%d body=%s", stateW.Code, stateW.Body.String())
	}
	mu.Lock()
	gotOllamaHits := ollamaHits
	failGoWith500 = false
	mu.Unlock()
	if gotOllamaHits != 0 {
		t.Fatalf("expected stateful request NEVER to failover to Ollama, got %d hits", gotOllamaHits)
	}

	// 5b. With AutoPrefixSessionAffinity=true and InjectPrefixOpenCodeSession=false,
	//     multi-turn requests STILL stick to the same Go key locally, while sending unique
	//     per-request gw-<16hex> x-opencode-session headers (NOT pfp-<hash>).
	cfgNoInject := *config.Get()
	cfgNoInject.AutoPrefixSessionAffinity = true
	cfgNoInject.InjectPrefixOpenCodeSession = false
	config.ResetForTest(&cfgNoInject)
	mu.Lock()
	seenGoAuths = nil
	seenGoSessions = nil
	mu.Unlock()
	for idx, body := range []map[string]any{convATurn1, convATurn2} {
		if w := post("/v1/chat/completions", body, nil); w.Code != http.StatusOK {
			t.Fatalf("no-inject turn %d status=%d body=%s", idx+1, w.Code, w.Body.String())
		}
	}
	mu.Lock()
	if len(seenGoAuths) != 2 || seenGoAuths[0] != seenGoAuths[1] {
		t.Fatalf("expected prefix affinity key stickiness with InjectPrefixOpenCodeSession=false, got %v", seenGoAuths)
	}
	if len(seenGoSessions) != 2 || seenGoSessions[0] == seenGoSessions[1] ||
		len(seenGoSessions[0]) != len("gw-")+16 || seenGoSessions[0][:3] != "gw-" ||
		len(seenGoSessions[1]) != len("gw-")+16 || seenGoSessions[1][:3] != "gw-" {
		t.Fatalf("expected unique gw-<16hex> x-opencode-session when InjectPrefixOpenCodeSession=false, got %v", seenGoSessions)
	}
	mu.Unlock()

	// 6. Disabling AutoPrefixSessionAffinity restores pure round-robin across turns without session headers,
	//    while still supplying a unique per-request gw-<hex> x-opencode-session so OpenCode Go never returns 400.
	cfgOff := *config.Get()
	cfgOff.AutoPrefixSessionAffinity = false
	config.ResetForTest(&cfgOff)
	mu.Lock()
	seenGoAuths = nil
	seenGoSessions = nil
	mu.Unlock()
	for i := 0; i < 4; i++ {
		if w := post("/v1/chat/completions", convATurn1, nil); w.Code != http.StatusOK {
			t.Fatalf("disabled-mode call %d status=%d", i, w.Code)
		}
	}
	mu.Lock()
	distinct := map[string]bool{}
	distinctSessions := map[string]bool{}
	for _, a := range seenGoAuths {
		distinct[a] = true
	}
	for _, s := range seenGoSessions {
		if len(s) != len("gw-")+16 || s[:3] != "gw-" {
			t.Fatalf("expected unique gw-<16hex> x-opencode-session when prefix affinity disabled, got %q", s)
		}
		distinctSessions[s] = true
	}
	mu.Unlock()
	if len(distinct) < 2 {
		t.Fatalf("expected round-robin across both keys when AutoPrefixSessionAffinity=false, got %v", seenGoAuths)
	}
	if len(distinctSessions) != 4 {
		t.Fatalf("expected unique per-request x-opencode-session when prefix affinity disabled, got %v", seenGoSessions)
	}
}
