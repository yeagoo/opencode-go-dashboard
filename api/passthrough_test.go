package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func zstdBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatalf("zstd new writer: %v", err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("zstd write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zstd close: %v", err)
	}
	return buf.Bytes()
}

func TestPassthroughQueryKeyRemovalAndAuthConflicts(t *testing.T) {
	if err := store.InitForTest("file:passthrough_auth?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var seenQuery string
	var seenGoogKey string
	var seenAuth string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		seenGoogKey = r.Header.Get("x-goog-api-key")
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":3,"totalTokenCount":8}}`))
	}))
	defer upstreamSrv.Close()

	cfg := config.Get()
	oldGoURL := cfg.GoBaseURL
	cfg.GoBaseURL = upstreamSrv.URL
	defer func() { cfg.GoBaseURL = oldGoURL }()

	config.RegisterModel(config.ModelRoute{
		ID:        "gemini-auth-test",
		Name:      "Gemini Auth Test",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolGenerateContent,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolGenerateContent,
				RealModel: "gemini-auth-test",
				Endpoints: map[string]config.TargetEndpoint{
					"generate-content": {Protocol: config.ProtocolGenerateContent, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("gemini-auth-test")

	tok, err := pool.CreateToken("gem-auth-client", "", 0, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_ = mustSeedKey(t, "real-upstream-gem-key", "go", "gem-key")

	r := NewRouter(pool.NewPicker())

	// 1. ?key= works on /v1beta/ path, MUST be stripped before reaching upstream, and ?alt=sse kept.
	req := httptest.NewRequest(http.MethodPost,
		"/v1beta/models/gemini-auth-test:generateContent?key="+tok.Token+"&alt=sse",
		strings.NewReader(`{"contents":[{"parts":[{"text":"hi"}]}]}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?key= auth on v1beta, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(seenQuery, tok.Token) || strings.Contains(seenQuery, "key=") {
		t.Fatalf("downstream gateway token leaked into upstream query: %q", seenQuery)
	}
	if seenQuery != "alt=sse" {
		t.Fatalf("expected upstream query alt=sse after stripping key, got %q", seenQuery)
	}
	if seenGoogKey != "real-upstream-gem-key" || seenAuth != "Bearer real-upstream-gem-key" {
		t.Fatalf("unexpected upstream auth headers: x-goog-api-key=%q auth=%q", seenGoogKey, seenAuth)
	}

	// 2. Conflicting Authorization + ?key= MUST fail with 400.
	conflictReq := httptest.NewRequest(http.MethodPost,
		"/v1beta/models/gemini-auth-test:generateContent?key="+tok.Token,
		strings.NewReader(`{}`))
	conflictReq.Header.Set("Authorization", "Bearer different-token")
	conflictW := httptest.NewRecorder()
	r.ServeHTTP(conflictW, conflictReq)
	if conflictW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on conflicting auth credentials, got %d: %s", conflictW.Code, conflictW.Body.String())
	}

	// 3. Conflicting x-goog-api-key + x-api-key MUST fail with 400.
	conflictReq2 := httptest.NewRequest(http.MethodPost,
		"/google/v1beta/models/gemini-auth-test:generateContent",
		strings.NewReader(`{}`))
	conflictReq2.Header.Set("x-goog-api-key", tok.Token)
	conflictReq2.Header.Set("x-api-key", "other")
	conflictW2 := httptest.NewRecorder()
	r.ServeHTTP(conflictW2, conflictReq2)
	if conflictW2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on conflicting x-goog-api-key + x-api-key, got %d: %s", conflictW2.Code, conflictW2.Body.String())
	}

	// 4. ?key= on non-v1beta routes (/v1/embeddings) MUST NOT authenticate.
	nonGemReq := httptest.NewRequest(http.MethodPost, "/v1/embeddings?key="+tok.Token, strings.NewReader(`{}`))
	nonGemW := httptest.NewRecorder()
	r.ServeHTTP(nonGemW, nonGemReq)
	if nonGemW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when ?key= is used on /v1/embeddings, got %d: %s", nonGemW.Code, nonGemW.Body.String())
	}
}

func TestPassthroughGeminiURLEscapedAndStreamSSE(t *testing.T) {
	if err := store.InitForTest("file:passthrough_gemini_sse?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var gotRawURI string
	var gotBody string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawURI = r.RequestURI
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if strings.Contains(r.RequestURI, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Encoding", "zstd")
			ssePayload := "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hello\"}]}}]}\n\n" +
				"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\" world\"}]}}],\"usageMetadata\":{\"promptTokenCount\":12,\"candidatesTokenCount\":5,\"totalTokenCount\":17}}\n\n"
			zw, _ := zstd.NewWriter(w)
			_, _ = zw.Write([]byte(ssePayload))
			_ = zw.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"unary"}]}}]}`))
	}))
	defer upstreamSrv.Close()

	cfg := config.Get()
	oldGoURL := cfg.GoBaseURL
	cfg.GoBaseURL = upstreamSrv.URL
	defer func() { cfg.GoBaseURL = oldGoURL }()

	config.RegisterModel(config.ModelRoute{
		ID:        "google/gemini-4-argon",
		Name:      "Gemini 4 Argon",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolGenerateContent,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolGenerateContent,
				RealModel: "google/gemini-4-argon",
				Endpoints: map[string]config.TargetEndpoint{
					"generate-content": {Protocol: config.ProtocolGenerateContent, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("google/gemini-4-argon")

	tok, err := pool.CreateToken("gem-sse-client", "", 0, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_ = mustSeedKey(t, "gem-key", "go", "gem")

	r := NewRouter(pool.NewPicker())

	// URL-escaped slash google%2Fgemini-4-argon + :streamGenerateContent?alt=sse + zstd response
	req := httptest.NewRequest(http.MethodPost,
		"/google/v1beta/models/google%2Fgemini-4-argon:streamGenerateContent?alt=sse",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}`))
	req.Header.Set("x-goog-api-key", tok.Token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for Gemini stream SSE, got %d: %s", w.Code, w.Body.String())
	}
	if gotRawURI != "/v1beta/models/google%2Fgemini-4-argon:streamGenerateContent?alt=sse" {
		t.Fatalf("unexpected upstream RequestURI: %q", gotRawURI)
	}
	if strings.Contains(gotBody, `"model"`) {
		t.Fatalf("did not expect injected \"model\" field in Gemini JSON payload: %s", gotBody)
	}
	if w.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected decompressed Content-Encoding to be removed, got %q", w.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(w.Body.String(), `"text":"Hello"`) || !strings.Contains(w.Body.String(), `"totalTokenCount":17`) {
		t.Fatalf("unexpected SSE body: %s", w.Body.String())
	}

	// Verify models%2F prefix stripping and URL-encoded : (%3A)
	req2 := httptest.NewRequest(http.MethodPost,
		"/v1beta/models/models%2Fgoogle%2Fgemini-4-argon%3AgenerateContent",
		strings.NewReader(`{"contents":[]}`))
	req2.Header.Set("x-goog-api-key", tok.Token)
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"unary"`) {
		t.Fatalf("expected models%%2F and %%3A decode to succeed, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestPassthroughEmbeddingsDecisionsAndEncodingErrors(t *testing.T) {
	if err := store.InitForTest("file:passthrough_emb_dec?mode=memory&cache=shared"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	gin.SetMode(gin.TestMode)

	var seenPaths []string
	var seenBodies []string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		seenBodies = append(seenBodies, string(b))
		if r.URL.Path == "/v1/embeddings" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes(t, []byte(`{"object":"list","data":[{"embedding":[0.1,0.2]}],"usage":{"prompt_tokens":4,"total_tokens":4}}`)))
			return
		}
		if r.URL.Path == "/systemone/v1/systemone" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "zstd")
			_, _ = w.Write(zstdBytes(t, []byte(`{"decision":"allow"}`)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upstreamSrv.Close()

	cfg := config.Get()
	oldGoURL := cfg.GoBaseURL
	cfg.GoBaseURL = upstreamSrv.URL
	defer func() { cfg.GoBaseURL = oldGoURL }()

	config.RegisterModel(config.ModelRoute{
		ID:        "emb-alias",
		Name:      "Embedding Model",
		ModelType: "embedding",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolEmbeddings,
		RealModel: "text-embedding-3-small",
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolEmbeddings,
				RealModel: "text-embedding-3-small",
				Endpoints: map[string]config.TargetEndpoint{
					"embeddings": {Protocol: config.ProtocolEmbeddings, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("emb-alias")

	config.RegisterModel(config.ModelRoute{
		ID:        "systemone",
		Name:      "SystemOne Decision",
		ModelType: "decision",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolSystemOne,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolSystemOne,
				RealModel: "systemone",
				Endpoints: map[string]config.TargetEndpoint{
					"systemone": {Protocol: config.ProtocolSystemOne, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("systemone")

	// Model supporting only Gemini interactions (NOT generate-content!)
	config.RegisterModel(config.ModelRoute{
		ID:        "interactions-only",
		Name:      "Interactions Only",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolInteractions,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolInteractions,
				RealModel: "interactions-only",
				Endpoints: map[string]config.TargetEndpoint{
					"interactions": {Protocol: config.ProtocolInteractions, BaseURL: "https://opencode.ai/inference/go/google/v1beta"},
				},
			},
		},
	})
	defer config.RemoveModel("interactions-only")

	tok, err := pool.CreateToken("pass-client", "", 0, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_ = mustSeedKey(t, "go-pass-key", "go", "go")

	r := NewRouter(pool.NewPicker())

	// 1. Embeddings with gzipped request body & gzipped upstream response
	gzBody := gzipBytes(t, []byte(`{"model":"emb-alias","input":"hello"}`))
	reqEmb := httptest.NewRequest(http.MethodPost, "/v1/embeddings", bytes.NewReader(gzBody))
	reqEmb.Header.Set("Authorization", "Bearer "+tok.Token)
	reqEmb.Header.Set("Content-Encoding", "gzip")
	reqEmb.Header.Set("Content-Type", "application/json")
	wEmb := httptest.NewRecorder()
	r.ServeHTTP(wEmb, reqEmb)
	if wEmb.Code != http.StatusOK {
		t.Fatalf("embeddings status = %d, want 200; body=%s", wEmb.Code, wEmb.Body.String())
	}
	if !strings.Contains(wEmb.Body.String(), `"prompt_tokens":4`) {
		t.Fatalf("embeddings gzip response not decoded cleanly: %s", wEmb.Body.String())
	}
	if len(seenBodies) == 0 || !strings.Contains(seenBodies[0], `"model":"text-embedding-3-small"`) {
		t.Fatalf("embeddings model rewrite failed: %v", seenBodies)
	}

	// 2. /v1/decisions and /systemone/v1/systemone with zstd request body (no "model" field) & zstd response
	zstdReqPayload := zstdBytes(t, []byte(`{"action":"check","prompt":"deploy?"}`))
	for _, path := range []string{"/v1/decisions", "/systemone/v1/systemone"} {
		reqDec := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(zstdReqPayload))
		reqDec.Header.Set("Authorization", "Bearer "+tok.Token)
		reqDec.Header.Set("Content-Encoding", "zstd")
		reqDec.Header.Set("Content-Type", "application/json")
		wDec := httptest.NewRecorder()
		r.ServeHTTP(wDec, reqDec)
		if wDec.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200; body=%s", path, wDec.Code, wDec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(wDec.Body.Bytes(), &doc); err != nil || doc["decision"] != "allow" {
			t.Fatalf("%s invalid response: %s (%v)", path, wDec.Body.String(), err)
		}
	}
	if len(seenPaths) < 3 || seenPaths[1] != "/systemone/v1/systemone" || seenPaths[2] != "/systemone/v1/systemone" {
		t.Fatalf("unexpected decision upstream paths: %v", seenPaths)
	}
	if strings.Contains(seenBodies[1], `"model"`) {
		t.Fatalf("decisions request unexpectedly mutated with model field: %s", seenBodies[1])
	}

	// 3. Reject unsupported/stacked Content-Encoding with 415
	for _, enc := range []string{"br", "gzip, zstd"} {
		badReq := httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(`{}`))
		badReq.Header.Set("Authorization", "Bearer "+tok.Token)
		badReq.Header.Set("Content-Encoding", enc)
		badW := httptest.NewRecorder()
		r.ServeHTTP(badW, badReq)
		if badW.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 for Content-Encoding=%q, got %d: %s", enc, badW.Code, badW.Body.String())
		}
	}

	// 4. Reject generateContent when model only supports interactions endpoint (422)
	interReq := httptest.NewRequest(http.MethodPost,
		"/v1beta/models/interactions-only:generateContent",
		strings.NewReader(`{"contents":[]}`))
	interReq.Header.Set("x-goog-api-key", tok.Token)
	interW := httptest.NewRecorder()
	r.ServeHTTP(interW, interReq)
	if interW.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for interactions-only on :generateContent, got %d: %s", interW.Code, interW.Body.String())
	}

	// 5. Reject non-embedding model on /v1/embeddings (422)
	wrongProtoReq := httptest.NewRequest(http.MethodPost,
		"/v1/embeddings",
		strings.NewReader(`{"model":"interactions-only","input":"hi"}`))
	wrongProtoReq.Header.Set("Authorization", "Bearer "+tok.Token)
	wrongProtoW := httptest.NewRecorder()
	r.ServeHTTP(wrongProtoW, wrongProtoReq)
	if wrongProtoW.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when routing non-embedding model to /v1/embeddings, got %d: %s", wrongProtoW.Code, wrongProtoW.Body.String())
	}

	// 6. Reject cross-protocol Chat -> Gemini model (422 unsupported_protocol)
	config.RegisterModel(config.ModelRoute{
		ID:        "gemini-only-model",
		Name:      "Gemini Only",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolGenerateContent,
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol:  config.ProtocolGenerateContent,
				RealModel: "gemini-only-model",
				Endpoints: map[string]config.TargetEndpoint{
					"generate-content": {Protocol: config.ProtocolGenerateContent, BaseURL: upstreamSrv.URL},
				},
			},
		},
	})
	defer config.RemoveModel("gemini-only-model")

	chatToGeminiReq := httptest.NewRequest(http.MethodPost,
		"/v1/chat/completions",
		strings.NewReader(`{"model":"gemini-only-model","messages":[{"role":"user","content":"hi"}]}`))
	chatToGeminiReq.Header.Set("Authorization", "Bearer "+tok.Token)
	chatToGeminiW := httptest.NewRecorder()
	r.ServeHTTP(chatToGeminiW, chatToGeminiReq)
	if chatToGeminiW.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when routing Chat -> Gemini-only model, got %d: %s", chatToGeminiW.Code, chatToGeminiW.Body.String())
	}
	if !strings.Contains(chatToGeminiW.Body.String(), "unsupported_protocol") {
		t.Fatalf("expected unsupported_protocol error envelope, got: %s", chatToGeminiW.Body.String())
	}
}
