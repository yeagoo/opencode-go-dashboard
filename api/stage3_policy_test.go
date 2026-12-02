package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestStage3PaygFallbackDailyBudgetAllowedModelsAndConsolidatedAttempts(t *testing.T) {
	if err := store.InitForTest("file:stage3_policy_gating?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var goCalls, zenCalls, ollamaCalls atomic.Int32
	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"go rolling rate limited"}}`))
	}))
	defer goSrv.Close()

	zenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-zen","object":"chat.completion","model":"zen-m","choices":[{"index":0,"message":{"role":"assistant","content":"from-zen"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":500,"total_tokens":1500}}`))
	}))
	defer zenSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-ol","object":"chat.completion","model":"ol-m","choices":[{"index":0,"message":{"role":"assistant","content":"from-ollama"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer ollamaSrv.Close()

	cfg := config.Get()
	oldGo, oldZen, oldOl := cfg.GoBaseURL, cfg.ZenBaseURL, cfg.OllamaBaseURL
	cfg.GoBaseURL, cfg.ZenBaseURL, cfg.OllamaBaseURL = goSrv.URL, zenSrv.URL, ollamaSrv.URL
	defer func() { cfg.GoBaseURL, cfg.ZenBaseURL, cfg.OllamaBaseURL = oldGo, oldZen, oldOl }()

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-go-zen-model",
		Name:      "S3 Go Zen",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamZen},
		Protocol:  config.ProtocolChat,
		RealModel: "s3-m",
		Pricing:   map[string]string{"prompt": "0.00001", "completion": "0.00002"}, // high unit price to trigger $0.01 daily limit in 1 call
	})
	defer config.RemoveModel("s3-go-zen-model")

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-go-ol-model",
		Name:      "S3 Go Ollama",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
		Protocol:  config.ProtocolChat,
		RealModel: "s3-ol",
	})
	defer config.RemoveModel("s3-go-ol-model")

	goKey := mustSeedKey(t, "k-go-1", "go", "go-1")
	_ = mustSeedKey(t, "k-zen-1", "zen", "zen-1")
	_ = mustSeedKey(t, "k-ol-1", "ollama", "ol-1")

	// Token 1: PAYG fallback disabled, allowed_models only allows s3-go-zen-model
	tokNoPayg, err := pool.CreateToken("no-payg", "go,zen", 0, nil,
		pool.WithPaygFallback(false),
		pool.WithAllowedModels([]string{"s3-go-zen-model"}),
	)
	if err != nil {
		t.Fatalf("create tokNoPayg: %v", err)
	}

	// Token 2: PAYG fallback enabled + $0.005 UTC daily cap (5_000_000 nano)
	tokBudget, err := pool.CreateToken("budget-payg", "go,zen,ollama", 0, nil,
		pool.WithPaygFallback(true),
		pool.WithDailyCostLimitNano(5_000_000),
	)
	if err != nil {
		t.Fatalf("create tokBudget: %v", err)
	}

	picker := pool.NewPicker()
	r := NewRouter(picker)

	// 1. Model not in allowed_models -> 403 model_not_allowed, 0 upstream hits
	reqDisallowed := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-ol-model","messages":[{"role":"user","content":"hi"}]}`))
	reqDisallowed.Header.Set("Authorization", "Bearer "+tokNoPayg.Token)
	wDis := httptest.NewRecorder()
	r.ServeHTTP(wDis, reqDisallowed)
	if wDis.Code != http.StatusForbidden || !strings.Contains(wDis.Body.String(), "model_not_allowed") {
		t.Fatalf("expected 403 model_not_allowed, got %d: %s", wDis.Code, wDis.Body.String())
	}

	// 2. go fails 429, allow_payg_fallback=false -> MUST preserve go 429 and NEVER hit zen
	reqNoPayg := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-zen-model","messages":[{"role":"user","content":"hi"}]}`))
	reqNoPayg.Header.Set("Authorization", "Bearer "+tokNoPayg.Token)
	wNoPayg := httptest.NewRecorder()
	r.ServeHTTP(wNoPayg, reqNoPayg)
	if wNoPayg.Code != http.StatusTooManyRequests {
		t.Fatalf("expected preserved go 429 when PAYG fallback disabled, got %d: %s", wNoPayg.Code, wNoPayg.Body.String())
	}
	if zenCalls.Load() != 0 {
		t.Fatalf("zen upstream MUST NOT be called when allow_payg_fallback=false (calls=%d)", zenCalls.Load())
	}

	// 3. tokBudget has allow_payg_fallback=true -> fails over to zen (costs $0.02 > $0.005 cap)
	reqPayg := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-zen-model","messages":[{"role":"user","content":"hi"}]}`))
	reqPayg.Header.Set("Authorization", "Bearer "+tokBudget.Token)
	wPayg := httptest.NewRecorder()
	r.ServeHTTP(wPayg, reqPayg)
	if wPayg.Code != http.StatusOK || !strings.Contains(wPayg.Body.String(), "from-zen") {
		t.Fatalf("expected zen failover 200, got %d: %s", wPayg.Code, wPayg.Body.String())
	}
	if zenCalls.Load() != 1 {
		t.Fatalf("expected 1 zen call, got %d", zenCalls.Load())
	}
	store.FlushUsageLogs(context.Background())

	// 4. Subsequent request on tokBudget reaches daily_cost_limit_nano -> zen blocked, preserves go 429
	reqOverBudget := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-zen-model","messages":[{"role":"user","content":"hi"}]}`))
	reqOverBudget.Header.Set("Authorization", "Bearer "+tokBudget.Token)
	wOver := httptest.NewRecorder()
	r.ServeHTTP(wOver, reqOverBudget)
	if zenCalls.Load() != 1 {
		t.Fatalf("zen upstream MUST NOT be called after daily UTC cost limit reached (calls=%d)", zenCalls.Load())
	}

	// Also verify direct zen-only attempt returns 429 daily_cost_limit_exceeded
	config.RegisterModel(config.ModelRoute{
		ID:       "s3-zen-only",
		Name:     "S3 Zen Only",
		Upstream: config.UpstreamZen,
		Upstreams: []config.Upstream{config.UpstreamZen},
		Protocol: config.ProtocolChat,
		RealModel: "s3-zen-only",
	})
	defer config.RemoveModel("s3-zen-only")
	reqZenDirect := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-zen-only","messages":[{"role":"user","content":"hi"}]}`))
	reqZenDirect.Header.Set("Authorization", "Bearer "+tokBudget.Token)
	wZenDirect := httptest.NewRecorder()
	r.ServeHTTP(wZenDirect, reqZenDirect)
	if wZenDirect.Code != http.StatusTooManyRequests || !strings.Contains(wZenDirect.Body.String(), "daily_cost_limit_exceeded") {
		t.Fatalf("expected 429 daily_cost_limit_exceeded, got %d: %s", wZenDirect.Code, wZenDirect.Body.String())
	}

	// 5. Consolidated single usage_logs row + 2 request_attempts across go -> ollama
	picker.ResetCooldown(goKey.ID)
	reqConsolidated := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-ol-model","messages":[{"role":"user","content":"hi"}]}`))
	reqConsolidated.Header.Set("Authorization", "Bearer "+tokBudget.Token)
	wCons := httptest.NewRecorder()
	r.ServeHTTP(wCons, reqConsolidated)
	if wCons.Code != http.StatusOK || !strings.Contains(wCons.Body.String(), "from-ollama") {
		t.Fatalf("expected ollama failover 200, got %d: %s", wCons.Code, wCons.Body.String())
	}
	store.FlushUsageLogs(context.Background())
	res, err := store.QueryUsageLogs(context.Background(), store.UsageFilter{Model: "s3-go-ol-model", Page: 1, PageSize: 10})
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("expected 1 consolidated usage log for s3-go-ol-model, got %#v (%v)", res.Items, err)
	}
	row := res.Items[0]
	if row.AttemptCount != 2 || row.FinalChannel != "ollama" || row.StatusCode != 200 {
		t.Fatalf("unexpected consolidated log fields: %#v", row)
	}
	atts, err := store.GetUsageLogAttempts(context.Background(), row.RequestID)
	if err != nil || len(atts) != 2 || atts[0].Channel != "go" || atts[0].StatusCode != 429 || atts[1].Channel != "ollama" || atts[1].StatusCode != 200 {
		t.Fatalf("unexpected request_attempts rows: %#v (%v)", atts, err)
	}
}

func TestStage3OutcomeUnknownNonReplayAcrossChannels(t *testing.T) {
	if err := store.InitForTest("file:stage3_outcome_unknown?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var zenHits atomic.Int32
	slowGoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slowGoSrv.Close()

	zenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zenHits.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer zenSrv.Close()

	cfg := config.Get()
	oldGo, oldZen, oldTimeout := cfg.GoBaseURL, cfg.ZenBaseURL, cfg.UpstreamTimeout
	cfg.GoBaseURL, cfg.ZenBaseURL, cfg.UpstreamTimeout = slowGoSrv.URL, zenSrv.URL, 1
	defer func() { cfg.GoBaseURL, cfg.ZenBaseURL, cfg.UpstreamTimeout = oldGo, oldZen, oldTimeout }()

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-timeout-model",
		Name:      "S3 Timeout",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamZen},
		Protocol:  config.ProtocolChat,
		RealModel: "m",
	})
	defer config.RemoveModel("s3-timeout-model")

	_ = mustSeedKey(t, "go-timeout-key", "go", "go")
	_ = mustSeedKey(t, "zen-never-hit-key", "zen", "zen")
	tok, _ := pool.CreateToken("timeout-tok", "", 0, nil, pool.WithPaygFallback(true))

	r := NewRouter(pool.NewPicker())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-timeout-model","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on post-send timeout, got %d: %s", w.Code, w.Body.String())
	}
	if zenHits.Load() != 0 {
		t.Fatalf("zen PAYG channel MUST NOT be replayed after outcome_unknown timeout (hits=%d)", zenHits.Load())
	}
	logs := mustAllUsageLogs(t)
	if len(logs) != 1 || logs[0].OutcomeStatus != store.OutcomeUnknown || logs[0].AttemptCount != 1 {
		t.Fatalf("expected 1 OutcomeUnknown log with AttemptCount=1, got %#v", logs)
	}
}

func TestStage3SessionAffinityStateLockPreflightAndHeaderCompliance(t *testing.T) {
	if err := store.InitForTest("file:stage3_session_headers?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var seenAuths []string
	var seenUAs []string
	var seenEmbSess string
	var msgGotBody string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		seenUAs = append(seenUAs, r.Header.Get("User-Agent"))
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/responses":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"resp_sticky_42","object":"response","model":"m","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}`))
		case "/v1/embeddings":
			seenEmbSess = r.Header.Get("x-opencode-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"embedding":[0.5]}]}`))
		case "/v1/chat/completions":
			msgGotBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chat-1","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","reasoning":"think-r","content":"done"},"finish_reason":"stop"}]}`))
		}
	}))
	defer upstreamSrv.Close()

	cfg := config.Get()
	oldGo, oldUA, oldInj := cfg.GoBaseURL, cfg.GatewayUA, cfg.InjectMissingUA
	cfg.GoBaseURL, cfg.GatewayUA, cfg.InjectMissingUA = upstreamSrv.URL, "opencode-test-ua/2.0", true
	defer func() { cfg.GoBaseURL, cfg.GatewayUA, cfg.InjectMissingUA = oldGo, oldUA, oldInj }()

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-resp-model",
		Name:      "S3 Responses",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolResponses,
		RealModel: "m",
	})
	defer config.RemoveModel("s3-resp-model")

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-emb",
		Name:      "S3 Emb",
		ModelType: "embedding",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolEmbeddings,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolEmbeddings,
				RealModel: "s3-emb",
				Endpoints: map[string]config.TargetEndpoint{
					"embeddings": {Protocol: config.ProtocolEmbeddings, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("s3-emb")

	// Model speaks Chat upstream with compatibility.reasoning_field = "reasoning"
	config.RegisterModel(config.ModelRoute{
		ID:       "s3-reason-field",
		Name:     "S3 Reason Field",
		Upstream: config.UpstreamGo,
		Protocol: config.ProtocolChat,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolChat,
				RealModel: "s3-reason-field",
				Endpoints: map[string]config.TargetEndpoint{
					"chat-completions": {
						Protocol: config.ProtocolChat,
						BaseURL:  upstreamSrv.URL,
						Compatibility: &config.TargetCompatibility{
							ReasoningField: "reasoning",
						},
					},
				},
			},
		},
	})
	defer config.RemoveModel("s3-reason-field")

	k1 := mustSeedKey(t, "k-aff-1", "go", "k1")
	_ = mustSeedKey(t, "k-aff-2", "go", "k2")
	tok, _ := pool.CreateToken("s3-client", "", 0, nil)
	picker := pool.NewPicker()
	r := NewRouter(picker)

	// 1. Responses turn 1 with x-opencode-session + preserved harness UA -> returns resp_sticky_42
	req1 := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"s3-resp-model","input":"hello"}`))
	req1.Header.Set("Authorization", "Bearer "+tok.Token)
	req1.Header.Set("x-opencode-session", "sess-sticky")
	req1.Header.Set("User-Agent", "opencode/1.9.0")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("turn 1 failed: %d %s", w1.Code, w1.Body.String())
	}
	firstKeyAuth := seenAuths[0]
	if seenUAs[0] != "opencode/1.9.0" {
		t.Fatalf("expected preserved coding harness UA, got %q", seenUAs[0])
	}

	// 2. Turn 2 with previous_response_id + generic Go-http-client UA -> stays locked on exact same key + injects GatewayUA
	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"s3-resp-model","input":"follow up","previous_response_id":"resp_sticky_42"}`))
	req2.Header.Set("Authorization", "Bearer "+tok.Token)
	req2.Header.Set("User-Agent", "Go-http-client/1.1")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || seenAuths[1] != firstKeyAuth {
		t.Fatalf("expected hard sticky lock to %q, got %q (%d)", firstKeyAuth, seenAuths[1], w2.Code)
	}
	if seenUAs[1] != "opencode-test-ua/2.0" {
		t.Fatalf("expected GatewayUA injection on generic client UA, got %q", seenUAs[1])
	}

	// 3. Embeddings does NOT get synthetic x-opencode-session injected
	reqEmb := httptest.NewRequest(http.MethodPost, "/v1/embeddings",
		strings.NewReader(`{"model":"s3-emb","input":"vec"}`))
	reqEmb.Header.Set("Authorization", "Bearer "+tok.Token)
	wEmb := httptest.NewRecorder()
	r.ServeHTTP(wEmb, reqEmb)
	if wEmb.Code != http.StatusOK || seenEmbSess != "" {
		t.Fatalf("embeddings status=%d seenEmbSess=%q (want empty)", wEmb.Code, seenEmbSess)
	}

	// 4. PreflightCheck rejects cross-protocol Responses -> Chat with previous_response_id (422)
	reqPreflight := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"s3-reason-field","input":"next","previous_response_id":"resp_sticky_42"}`))
	reqPreflight.Header.Set("Authorization", "Bearer "+tok.Token)
	wPre := httptest.NewRecorder()
	r.ServeHTTP(wPre, reqPreflight)
	if wPre.Code != http.StatusUnprocessableEntity || !strings.Contains(wPre.Body.String(), "unsupported_capability") {
		t.Fatalf("expected 422 unsupported_capability for cross-proto previous_response_id, got %d: %s", wPre.Code, wPre.Body.String())
	}

	// 5. Cross-protocol Messages -> Chat with custom compatibility.reasoning_field = "reasoning"
	msgToChatReq := httptest.NewRequest(http.MethodPost, "/v1/messages",
		strings.NewReader(`{"model":"s3-reason-field","max_tokens":100,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"cot"},{"type":"text","text":"a"}]},{"role":"user","content":"b"}]}`))
	msgToChatReq.Header.Set("x-api-key", tok.Token)
	wRF := httptest.NewRecorder()
	r.ServeHTTP(wRF, msgToChatReq)
	if wRF.Code != http.StatusOK {
		t.Fatalf("messages->chat with reasoning_field status=%d: %s", wRF.Code, wRF.Body.String())
	}
	if !strings.Contains(msgGotBody, `"reasoning":"cot"`) {
		t.Fatalf("expected upstream chat body to use compatibility.reasoning_field=reasoning, got: %s", msgGotBody)
	}
	var msgResp map[string]any
	if err := json.Unmarshal(wRF.Body.Bytes(), &msgResp); err != nil {
		t.Fatalf("decode messages response: %v", err)
	}
	contentBytes, _ := json.Marshal(msgResp["content"])
	if !strings.Contains(string(contentBytes), `"thinking":"think-r"`) {
		t.Fatalf("expected upstream 'reasoning' field mapped back to thinking block: %s", string(contentBytes))
	}

	// 6. State-lock rejection (409) when bound key cools down
	boundKeyID := k1.ID
	if firstKeyAuth != "Bearer k-aff-1" {
		if all, _ := store.ListKeys("go"); len(all) == 2 {
			for _, k := range all {
				if "Bearer "+k.Value == firstKeyAuth {
					boundKeyID = k.ID
				}
			}
		}
	}
	picker.MarkFailureWithQuota(boundKeyID, http.StatusTooManyRequests, nil, `{"quota":{"rolling":{"usagePercent":100,"resetInSec":300}}}`)
	reqLocked := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"s3-resp-model","input":"again","previous_response_id":"resp_sticky_42"}`))
	reqLocked.Header.Set("Authorization", "Bearer "+tok.Token)
	wLocked := httptest.NewRecorder()
	r.ServeHTTP(wLocked, reqLocked)
	if wLocked.Code != http.StatusConflict || !strings.Contains(wLocked.Body.String(), "session_state_locked") {
		t.Fatalf("expected 409 session_state_locked when bound key cools down, got %d: %s", wLocked.Code, wLocked.Body.String())
	}
	_ = bytes.Buffer{}
}
