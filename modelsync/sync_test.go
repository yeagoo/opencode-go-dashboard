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

func TestSyncGoOllamaPriorityAndModelTypeConflictGuard(t *testing.T) {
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
					"id":"unsupported-video-gen",
					"canonical_id":"video/gen-1",
					"type":"video",
					"recommended_api":"videos"
				}
			]
		}`))
	}))
	defer goSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[{"name":"deepseek-v4.1-flash"},{"name":"qwen3-coder:480b"},{"name":"jev-1.14"}]}`))
	}))
	defer ollamaSrv.Close()

	res, err := Sync(context.Background(), Options{
		GoModelsURL:     goSrv.URL,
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

	// Verify priority Go -> Ollama and reasoning_field capture:
	ds, ok := config.LookupModel("deepseek-v4.1-flash")
	if !ok {
		t.Fatal("deepseek-v4.1-flash missing")
	}
	if len(ds.Upstreams) != 2 || ds.Upstreams[0] != config.UpstreamGo || ds.Upstreams[1] != config.UpstreamOllama {
		t.Fatalf("unexpected channel priority: %v", ds.Upstreams)
	}
	if ds.TargetReasoningField(config.UpstreamGo, config.ProtocolChat) != "reasoning_content" {
		t.Fatalf("missing reasoning_field from OpenCode compatibility spec")
	}

	// Verify model_type conflict prevented merging ollama chat into decision model jev-1.14:
	jev, ok := config.LookupModel("jev-1.14")
	if !ok || len(jev.Upstreams) != 1 || jev.Upstreams[0] != config.UpstreamGo {
		t.Fatalf("model_type conflict should prevent blind ollama merge: %+v", jev)
	}
}

func TestSyncPartialSourceFailureDoesNotWipeRoutes(t *testing.T) {
	setupModelSyncTest(t)

	goodGo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"m1","type":"chat","recommended_api":"chat-completions","api":{"chat-completions":{"base_url":"https://opencode.ai/inference/go/openai/v1"}}}]}`))
	}))
	defer goodGo.Close()
	goodOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"m1"},{"name":"ollama-m2"}]}`))
	}))
	defer goodOllama.Close()

	_, err := Sync(context.Background(), Options{GoModelsURL: goodGo.URL, OllamaModelsURL: goodOllama.URL})
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	badOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badOllama.Close()

	res, err := Sync(context.Background(), Options{GoModelsURL: goodGo.URL, OllamaModelsURL: badOllama.URL})
	if err != nil {
		t.Fatalf("partial failure sync should not fail completely: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning when ollama failed")
	}
	if m1, ok := config.LookupModel("m1"); !ok || len(m1.Upstreams) != 2 {
		t.Fatalf("expected existing ollama channel preserved on m1 during ollama failure: ok=%v %+v", ok, m1)
	}
	if m2, ok := config.LookupModel("ollama-m2"); !ok || !m2.IsEnabled() {
		t.Fatalf("expected ollama-m2 preserved enabled during ollama failure: ok=%v %+v", ok, m2)
	}
}

func TestSyncRespectsCustomizedSingleUpstreamWithoutStaleTargetLeak(t *testing.T) {
	setupModelSyncTest(t)

	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-v4.1-flash","name":"DeepSeek V4.1 Flash","type":"chat","recommended_api":"chat-completions","api":{"chat-completions":{"base_url":"https://opencode.ai/inference/go/openai/v1"}}}]}`))
	}))
	defer goSrv.Close()
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"deepseek-v4.1-flash"}]}`))
	}))
	defer ollamaSrv.Close()

	// Seed customized single-channel route that still had stale ollama target persisted.
	seed := store.ModelRouteRow{
		ID:                   "deepseek-v4.1-flash",
		Name:                 "deepseek-v4.1-flash",
		ModelType:            "chat",
		PrimaryChannel:       "go",
		ChannelsJSON:         `["go"]`,
		TargetsJSON:          `{"go":{"real_model":"deepseek-v4.1-flash","protocol":"chat","group":"go"},"ollama":{"real_model":"deepseek-v4.1-flash","protocol":"chat","group":"ollama"}}`,
		Status:               config.ModelStatusEnabled,
		IsCustomized:         true,
		CustomizedFieldsJSON: `["name","upstreams"]`,
	}
	if err := store.SaveModelRoute(&seed); err != nil {
		t.Fatalf("seed route: %v", err)
	}

	if _, err := Sync(context.Background(), Options{GoModelsURL: goSrv.URL, OllamaModelsURL: ollamaSrv.URL}); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	got, ok := config.LookupModel("deepseek-v4.1-flash")
	if !ok {
		t.Fatal("missing deepseek-v4.1-flash after sync")
	}
	if err := config.ValidateModelRoute(got); err != nil {
		t.Fatalf("expected valid route after sync, got: %v", err)
	}
	if len(got.Upstreams) != 1 || got.Upstreams[0] != config.UpstreamGo {
		t.Fatalf("expected customized upstreams [go] preserved, got %+v", got.Upstreams)
	}
	if _, hasOllama := got.Targets[config.UpstreamOllama]; hasOllama {
		t.Fatalf("expected stale ollama target pruned, got %+v", got.Targets)
	}
}
