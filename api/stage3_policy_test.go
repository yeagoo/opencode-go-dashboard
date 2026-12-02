package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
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

func TestStage3AllowedChannelsAllowedModelsAndConsolidatedAttempts(t *testing.T) {
	if err := store.InitForTest("file:stage3_policy_gating?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var goCalls, ollamaCalls atomic.Int32
	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"go rolling rate limited"}}`))
	}))
	defer goSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-ol","object":"chat.completion","model":"ol-m","choices":[{"index":0,"message":{"role":"assistant","content":"from-ollama"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer ollamaSrv.Close()

	cfg := config.Get()
	oldGo, oldOl := cfg.GoBaseURL, cfg.OllamaBaseURL
	cfg.GoBaseURL, cfg.OllamaBaseURL = goSrv.URL, ollamaSrv.URL
	defer func() { cfg.GoBaseURL, cfg.OllamaBaseURL = oldGo, oldOl }()

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-go-ol-model",
		Name:      "S3 Go Ollama",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
		Protocol:  config.ProtocolChat,
		RealModel: "s3-ol",
	})
	defer config.RemoveModel("s3-go-ol-model")

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-disallowed-model",
		Name:      "S3 Disallowed",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolChat,
		RealModel: "s3-dis",
	})
	defer config.RemoveModel("s3-disallowed-model")

	goKey := mustSeedKey(t, "k-go-1", "go", "go-1")
	_ = mustSeedKey(t, "k-ol-1", "ollama", "ol-1")

	// Token 1: allowed_channels only go, allowed_models only s3-go-ol-model.
	tokGoOnly, err := pool.CreateToken("go-only", "go", 0, nil,
		pool.WithAllowedModels([]string{"s3-go-ol-model"}),
	)
	if err != nil {
		t.Fatalf("create tokGoOnly: %v", err)
	}

	// Token 2: allows both go and ollama.
	tokBoth, err := pool.CreateToken("go-ollama", "go,ollama", 0, nil)
	if err != nil {
		t.Fatalf("create tokBoth: %v", err)
	}

	picker := pool.NewPicker()
	r := NewRouter(picker)

	// 1. Model not in allowed_models -> 403 model_not_allowed, 0 upstream hits.
	reqDisallowed := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-disallowed-model","messages":[{"role":"user","content":"hi"}]}`))
	reqDisallowed.Header.Set("Authorization", "Bearer "+tokGoOnly.Token)
	wDis := httptest.NewRecorder()
	r.ServeHTTP(wDis, reqDisallowed)
	if wDis.Code != http.StatusForbidden || !strings.Contains(wDis.Body.String(), "model_not_allowed") {
		t.Fatalf("expected 403 model_not_allowed, got %d: %s", wDis.Code, wDis.Body.String())
	}

	// 2. go fails 429 and tokGoOnly does not permit ollama -> preserves 429 and never hits ollama.
	reqGoOnly := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-ol-model","messages":[{"role":"user","content":"hi"}]}`))
	reqGoOnly.Header.Set("Authorization", "Bearer "+tokGoOnly.Token)
	wGoOnly := httptest.NewRecorder()
	r.ServeHTTP(wGoOnly, reqGoOnly)
	if wGoOnly.Code != http.StatusTooManyRequests {
		t.Fatalf("expected preserved go 429 when ollama not allowed, got %d: %s", wGoOnly.Code, wGoOnly.Body.String())
	}
	if ollamaCalls.Load() != 0 {
		t.Fatalf("ollama upstream MUST NOT be called when disallowed (calls=%d)", ollamaCalls.Load())
	}

	// 3. Consolidated single usage_logs row + 2 request_attempts across go -> ollama.
	picker.ResetCooldown(goKey.ID)
	reqConsolidated := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"s3-go-ol-model","messages":[{"role":"user","content":"hi"}]}`))
	reqConsolidated.Header.Set("Authorization", "Bearer "+tokBoth.Token)
	wCons := httptest.NewRecorder()
	r.ServeHTTP(wCons, reqConsolidated)
	if wCons.Code != http.StatusOK || !strings.Contains(wCons.Body.String(), "from-ollama") {
		t.Fatalf("expected ollama failover 200, got %d: %s", wCons.Code, wCons.Body.String())
	}
	store.FlushUsageLogs(context.Background())
	res, err := store.QueryUsageLogs(context.Background(), store.UsageFilter{Model: "s3-go-ol-model", Page: 1, PageSize: 10})
	if err != nil || len(res.Items) != 2 {
		t.Fatalf("expected 2 usage logs (go-only + consolidated), got %#v (%v)", res.Items, err)
	}
	var consolidated *store.UsageLog
	for i := range res.Items {
		if res.Items[i].StatusCode == 200 {
			consolidated = &res.Items[i]
		}
	}
	if consolidated == nil || consolidated.AttemptCount != 2 || consolidated.FinalChannel != "ollama" {
		t.Fatalf("unexpected consolidated log fields: %#v", consolidated)
	}
	atts, err := store.GetUsageLogAttempts(context.Background(), consolidated.RequestID)
	if err != nil || len(atts) != 2 || atts[0].Channel != "go" || atts[0].StatusCode != 429 || atts[1].Channel != "ollama" || atts[1].StatusCode != 200 {
		t.Fatalf("unexpected request_attempts rows: %#v (%v)", atts, err)
	}
}

func TestStage3OutcomeUnknownTimeoutAndPostWriteEOFNonReplay(t *testing.T) {
	if err := store.InitForTest("file:stage3_outcome_unknown?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	// Subtest A: Post-send timeout -> 504 OutcomeUnknown, never replays.
	t.Run("timeout", func(t *testing.T) {
		var olHits atomic.Int32
		slowGoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}))
		defer slowGoSrv.Close()

		olSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			olHits.Add(1)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer olSrv.Close()

		cfg := config.Get()
		oldGo, oldOl, oldTimeout := cfg.GoBaseURL, cfg.OllamaBaseURL, cfg.UpstreamTimeout
		cfg.GoBaseURL, cfg.OllamaBaseURL, cfg.UpstreamTimeout = slowGoSrv.URL, olSrv.URL, 1
		defer func() { cfg.GoBaseURL, cfg.OllamaBaseURL, cfg.UpstreamTimeout = oldGo, oldOl, oldTimeout }()

		config.RegisterModel(config.ModelRoute{
			ID:        "s3-timeout-model",
			Name:      "S3 Timeout",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
			Protocol:  config.ProtocolChat,
			RealModel: "m",
		})
		defer config.RemoveModel("s3-timeout-model")

		_ = mustSeedKey(t, "go-timeout-key", "go", "go")
		_ = mustSeedKey(t, "ol-never-hit-key", "ollama", "ol")
		tok, _ := pool.CreateToken("timeout-tok", "", 0, nil)

		r := NewRouter(pool.NewPicker())
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"s3-timeout-model","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504 on post-send timeout, got %d: %s", w.Code, w.Body.String())
		}
		if olHits.Load() != 0 {
			t.Fatalf("fallback channel MUST NOT be replayed after outcome_unknown timeout (hits=%d)", olHits.Load())
		}
		logs := mustAllUsageLogs(t)
		if len(logs) != 1 || logs[0].OutcomeStatus != store.OutcomeUnknown || logs[0].AttemptCount != 1 {
			t.Fatalf("expected 1 OutcomeUnknown log with AttemptCount=1, got %#v", logs)
		}
	})

	// Subtest B: Post-write EOF (request received by server, socket closed abruptly) -> 502 OutcomeUnknown, NEVER replayed.
	t.Run("post_write_eof_never_replayed", func(t *testing.T) {
		if err := store.InitForTest("file:stage3_post_write_eof?mode=memory&cache=shared"); err != nil {
			t.Fatalf("init db: %v", err)
		}
		var olHits atomic.Int32
		eofGoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}))
		defer eofGoSrv.Close()

		olSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			olHits.Add(1)
			_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"replayed"}}]}`))
		}))
		defer olSrv.Close()

		cfg := config.Get()
		oldGo, oldOl := cfg.GoBaseURL, cfg.OllamaBaseURL
		cfg.GoBaseURL, cfg.OllamaBaseURL = eofGoSrv.URL, olSrv.URL
		defer func() { cfg.GoBaseURL, cfg.OllamaBaseURL = oldGo, oldOl }()

		config.RegisterModel(config.ModelRoute{
			ID:        "s3-eof-model",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
			Protocol:  config.ProtocolChat,
			RealModel: "m",
		})
		defer config.RemoveModel("s3-eof-model")

		_ = mustSeedKey(t, "go-eof-key", "go", "go-eof")
		_ = mustSeedKey(t, "ol-never-eof-key", "ollama", "ol-eof")
		tok, _ := pool.CreateToken("eof-tok", "go,ollama", 0, nil)

		r := NewRouter(pool.NewPicker())
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"s3-eof-model","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 on post-write EOF, got %d: %s", w.Code, w.Body.String())
		}
		if olHits.Load() != 0 {
			t.Fatalf("MUST NOT replay after request bytes transmitted (olHits=%d)", olHits.Load())
		}
		logs := mustAllUsageLogs(t)
		if len(logs) != 1 || logs[0].OutcomeStatus != store.OutcomeUnknown || logs[0].ErrorType != "upstream_outcome_unknown" {
			t.Fatalf("expected OutcomeUnknown log, got %#v", logs)
		}
	})

	// Subtest C: Pre-write TCP dial refused MUST still safely replay to healthy fallback channel.
	t.Run("pre_dial_failure_still_replays", func(t *testing.T) {
		if err := store.InitForTest("file:stage3_pre_dial?mode=memory&cache=shared"); err != nil {
			t.Fatalf("init db: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		closedAddr := "http://" + ln.Addr().String()
		_ = ln.Close()

		olSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"recovered-after-dial-fail"}}]}`))
		}))
		defer olSrv.Close()

		cfg := config.Get()
		oldGo, oldOl := cfg.GoBaseURL, cfg.OllamaBaseURL
		cfg.GoBaseURL, cfg.OllamaBaseURL = closedAddr, olSrv.URL
		defer func() { cfg.GoBaseURL, cfg.OllamaBaseURL = oldGo, oldOl }()

		config.RegisterModel(config.ModelRoute{
			ID:        "s3-dial-model",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
			Protocol:  config.ProtocolChat,
			RealModel: "m",
		})
		defer config.RemoveModel("s3-dial-model")

		_ = mustSeedKey(t, "go-dial-key", "go", "go-dial")
		_ = mustSeedKey(t, "ol-dial-key", "ollama", "ol-dial")
		tok, _ := pool.CreateToken("dial-tok", "go,ollama", 0, nil)

		r := NewRouter(pool.NewPicker())
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"s3-dial-model","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "recovered-after-dial-fail") {
			t.Fatalf("expected 200 failover after pre-write dial error, got %d: %s", w.Code, w.Body.String())
		}
	})
}

func TestStage3PreUpstreamFailureReleasesMaxRequestsReservation(t *testing.T) {
	if err := store.InitForTest("file:stage3_req_reserve?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	cfg := config.Get()
	oldGo := cfg.GoBaseURL
	cfg.GoBaseURL = srv.URL
	defer func() { cfg.GoBaseURL = oldGo }()

	config.RegisterModel(config.ModelRoute{
		ID:        "s3-reserve-model",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolChat,
		RealModel: "s3-reserve-model",
	})
	defer config.RemoveModel("s3-reserve-model")

	k := mustSeedKey(t, "go-res-key", "go", "res")
	tok, err := pool.CreateToken("res-tok", "go", 0, nil, pool.WithMaxRequests(2), pool.WithAllowedModels([]string{"s3-reserve-model"}))
	if err != nil {
		t.Fatalf("create tok: %v", err)
	}

	r := NewRouter(pool.NewPicker())

	// 1. Unsupported Content-Encoding -> 415 from ReadClientRequestBody
	reqBadEnc := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
	reqBadEnc.Header.Set("Authorization", "Bearer "+tok.Token)
	reqBadEnc.Header.Set("Content-Encoding", "br")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, reqBadEnc)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", w.Code)
	}

	// 2. Missing model -> 404
	reqMissing := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"missing-m","messages":[]}`))
	reqMissing.Header.Set("Authorization", "Bearer "+tok.Token)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqMissing)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}

	// 3. No healthy keys -> 503 inside proxyGoUpstream before dispatch
	_, _ = store.ToggleKey(k.ID) // disable key
	reqNoKey := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"s3-reserve-model","messages":[{"role":"user","content":"hi"}]}`))
	reqNoKey.Header.Set("Authorization", "Bearer "+tok.Token)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqNoKey)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 no healthy key, got %d: %s", w.Code, w.Body.String())
	}

	// 4. Preflight reject (previous_response_id on chat->chat/messages) -> 422
	_, _ = store.ToggleKey(k.ID) // re-enable
	config.RegisterModel(config.ModelRoute{
		ID:        "s3-res-msg",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolMessages,
		RealModel: "s3-res-msg",
	})
	defer config.RemoveModel("s3-res-msg")
	tokAllowBoth, err := pool.CreateToken("res-tok-2", "go", 0, nil, pool.WithMaxRequests(2))
	if err != nil {
		t.Fatalf("create tokAllowBoth: %v", err)
	}
	reqPreflight := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"s3-res-msg","previous_response_id":"resp_1","input":"hi"}`))
	reqPreflight.Header.Set("Authorization", "Bearer "+tokAllowBoth.Token)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqPreflight)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 preflight failure, got %d: %s", w.Code, w.Body.String())
	}

	got1, _ := store.GetTokenByID(tok.ID)
	got2, _ := store.GetTokenByID(tokAllowBoth.ID)
	if got1.RequestsUsed != 0 || got2.RequestsUsed != 0 {
		t.Fatalf("pre-upstream failures leaked request slots: tok1=%d tok2=%d", got1.RequestsUsed, got2.RequestsUsed)
	}

	// Now 2 valid calls succeed, 3rd hits request_limit_exceeded.
	for i := 0; i < 2; i++ {
		reqOK := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"s3-reserve-model","messages":[{"role":"user","content":"hi"}]}`))
		reqOK.Header.Set("Authorization", "Bearer "+tok.Token)
		w = httptest.NewRecorder()
		r.ServeHTTP(w, reqOK)
		if w.Code != http.StatusOK {
			t.Fatalf("valid call %d failed: %d %s", i, w.Code, w.Body.String())
		}
	}
	reqExceeded := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"s3-reserve-model","messages":[{"role":"user","content":"hi"}]}`))
	reqExceeded.Header.Set("Authorization", "Bearer "+tok.Token)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqExceeded)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 request_limit_exceeded on 3rd valid call, got %d", w.Code)
	}
}

func TestStage3TrustedProxiesClientIPHandling(t *testing.T) {
	cfg := config.Get()
	oldProxies := cfg.TrustedProxies
	defer func() { cfg.TrustedProxies = oldProxies }()

	// Empty TRUSTED_PROXIES -> X-Forwarded-For ignored.
	cfg.TrustedProxies = ""
	rUntrusted := NewRouter(pool.NewPicker())
	var seenIP string
	rUntrusted.GET("/test-ip", func(c *gin.Context) {
		seenIP = c.ClientIP()
		c.Status(http.StatusOK)
	})
	req1 := httptest.NewRequest(http.MethodGet, "/test-ip", nil)
	req1.RemoteAddr = "203.0.113.10:1234"
	req1.Header.Set("X-Forwarded-For", "1.2.3.4")
	rUntrusted.ServeHTTP(httptest.NewRecorder(), req1)
	if seenIP != "203.0.113.10" {
		t.Fatalf("expected spoofed XFF ignored when TRUSTED_PROXIES empty, got %q", seenIP)
	}

	// Trusted proxy CIDR -> honors XFF from proxy peer, ignores direct non-proxy peer.
	cfg.TrustedProxies = "172.16.0.0/12"
	rTrusted := NewRouter(pool.NewPicker())
	rTrusted.GET("/test-ip", func(c *gin.Context) {
		seenIP = c.ClientIP()
		c.Status(http.StatusOK)
	})
	reqFromProxy := httptest.NewRequest(http.MethodGet, "/test-ip", nil)
	reqFromProxy.RemoteAddr = "172.17.0.2:4433"
	reqFromProxy.Header.Set("X-Forwarded-For", "198.51.100.77")
	rTrusted.ServeHTTP(httptest.NewRecorder(), reqFromProxy)
	if seenIP != "198.51.100.77" {
		t.Fatalf("expected XFF honored from trusted proxy peer, got %q", seenIP)
	}

	reqSpoofDirect := httptest.NewRequest(http.MethodGet, "/test-ip", nil)
	reqSpoofDirect.RemoteAddr = "203.0.113.99:5555"
	reqSpoofDirect.Header.Set("X-Forwarded-For", "8.8.8.8")
	rTrusted.ServeHTTP(httptest.NewRecorder(), reqSpoofDirect)
	if seenIP != "203.0.113.99" {
		t.Fatalf("expected XFF ignored from untrusted direct peer, got %q", seenIP)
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
