package modelsync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

func setupModelSyncTest(t *testing.T) {
	t.Helper()
	config.ResetForTest(&config.Config{
		DBPath:                    ":memory:",
		AdminPassword:             "strong-test-password",
		JWTSecret:                 "0123456789abcdef0123456789abcdef",
		AllowPrivateUpstreamHosts: "127.0.0.1",
	})
	upstream.CloseIdleConnections()
	if err := store.InitForTest(""); err != nil {
		t.Fatalf("InitForTest: %v", err)
	}
	config.ReplaceModels(nil)
	t.Cleanup(func() {
		_ = store.Close()
		config.ReplaceModels(nil)
		config.ResetForTest(nil)
		upstream.CloseIdleConnections()
	})
}

func TestSyncGoZenOllamaPriorityAndCanonicalConflictGuard(t *testing.T) {
	setupModelSyncTest(t)

	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object":"list",
			"data":[
				{
					"id":"deepseek-v4.1-flash",
					"name":"DeepSeek V4.1 Flash",
					"canonical_id":"deepseek/v4.1-flash",
					"type":"chat",
					"limit":{"context":1000000,"output":384000},
					"modalities":{"input":["text","image/png"]},
					"capabilities":{"tools":{"supported":true},"reasoning":{"supported":true}},
					"recommended_api":"chat-completions",
					"api":{"chat-completions":{"base_url":"https://opencode.ai/inference/go/openai/v1","compatibility":{"reasoning_field":"reasoning_content"}}}
				},
				{
					"id":"gemini-4-argon",
					"name":"Gemini 4 Argon",
					"canonical_id":"google/gemini-4-argon",
					"type":"chat",
					"recommended_api":"interactions",
					"api":{
						"generate-content":{"base_url":"https://opencode.ai/inference/go/google/v1beta"},
						"interactions":{"base_url":"https://opencode.ai/inference/go/google/v1beta"}
					}
				},
				{
					"id":"jev-1.14",
					"name":"Jev 1.14",
					"canonical_id":"typesafe/jev-1.14",
					"type":"decision",
					"recommended_api":"systemone",
					"api":{"systemone":{"base_url":"https://opencode.ai/inference/go/systemone/v1"}}
				},
				{
					"id":"conflict-id",
					"canonical_id":"providerA/model-x",
					"type":"chat",
					"recommended_api":"chat-completions",
					"api":{"chat-completions":{"base_url":"https://opencode.ai/inference/go/openai/v1"}}
				}
			]
		}`))
	}))
	defer goSrv.Close()

	zenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object":"list",
			"data":[
				{
					"id":"deepseek-v4.1-flash",
					"canonical_id":"deepseek/v4.1-flash",
					"type":"chat",
					"recommended_api":"chat-completions",
					"api":{"chat-completions":{"base_url":"https://opencode.ai/inference/openai/v1"}}
				},
				{
					"id":"zen-only-embedding",
					"canonical_id":"openai/emb-3",
					"type":"embedding",
					"recommended_api":"embeddings",
					"api":{"embeddings":{"base_url":"https://opencode.ai/inference/openai/v1"}}
				},
				{
					"id":"unsupported-video-gen",
					"canonical_id":"video/gen-1",
					"type":"video",
					"recommended_api":"videos"
				},
				{
					"id":"conflict-id",
					"canonical_id":"providerB/totally-different",
					"type":"chat",
					"recommended_api":"messages",
					"api":{"messages":{"base_url":"https://opencode.ai/inference/anthropic/v1"}}
				}
			]
		}`))
	}))
	defer zenSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[{"name":"deepseek-v4.1-flash"},{"name":"qwen3-coder:480b"}]}`))
	}))
	defer ollamaSrv.Close()

	res, err := Sync(context.Background(), Options{
		GoModelsURL:     goSrv.URL,
		ZenModelsURL:    zenSrv.URL,
		OllamaModelsURL: ollamaSrv.URL,
		Now:             func() time.Time { return time.Unix(100, 0) },
	})
	if err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if res.SkippedCount != 1 {
		t.Fatalf("SkippedCount = %d, want 1 (video model)", res.SkippedCount)
	}
	if _, ok := config.LookupModel("unsupported-video-gen"); ok {
		t.Fatal("unsupported video model should not be registered")
	}

	// Verify priority Go -> Zen -> Ollama and reasoning_field capture:
	ds, ok := config.LookupModel("deepseek-v4.1-flash")
	if !ok {
		t.Fatal("deepseek-v4.1-flash missing")
	}
	if len(ds.Upstreams) != 3 || ds.Upstreams[0] != config.UpstreamGo || ds.Upstreams[1] != config.UpstreamZen || ds.Upstreams[2] != config.UpstreamOllama {
		t.Fatalf("unexpected channel priority: %v", ds.Upstreams)
	}
	if ds.TargetReasoningField(config.UpstreamGo, config.ProtocolChat) != "reasoning_content" {
		t.Fatalf("missing reasoning_field from OpenCode compatibility spec")
	}

	// Verify canonical conflict prevented blind Zen merge onto conflict-id:
	conf, ok := config.LookupModel("conflict-id")
	if !ok || len(conf.Upstreams) != 1 || conf.Upstreams[0] != config.UpstreamGo {
		t.Fatalf("canonical conflict should prevent blind merge: %+v", conf)
	}
}

func TestSyncPartialSourceFailureDoesNotWipeRoutes(t *testing.T) {
	setupModelSyncTest(t)

	goodGo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"m1","type":"chat","recommended_api":"chat-completions","api":{"chat-completions":{"base_url":"https://opencode.ai/inference/go/openai/v1"}}}]}`))
	}))
	defer goodGo.Close()
	goodZen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"m1","type":"chat","recommended_api":"chat-completions","api":{"chat-completions":{"base_url":"https://opencode.ai/inference/openai/v1"}}},{"id":"zen-m2","type":"chat","recommended_api":"messages","api":{"messages":{"base_url":"https://opencode.ai/inference/anthropic/v1"}}}]}`))
	}))
	defer goodZen.Close()

	_, err := Sync(context.Background(), Options{GoModelsURL: goodGo.URL, ZenModelsURL: goodZen.URL})
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	badZen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badZen.Close()

	res, err := Sync(context.Background(), Options{GoModelsURL: goodGo.URL, ZenModelsURL: badZen.URL})
	if err != nil {
		t.Fatalf("partial failure sync should not fail completely: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning when zen failed")
	}
	if m1, ok := config.LookupModel("m1"); !ok || len(m1.Upstreams) != 2 {
		t.Fatalf("expected existing zen channel preserved on m1 during zen failure: ok=%v %+v", ok, m1)
	}
	if m2, ok := config.LookupModel("zen-m2"); !ok || !m2.IsEnabled() {
		t.Fatalf("expected zen-m2 preserved enabled during zen failure: ok=%v %+v", ok, m2)
	}
}
