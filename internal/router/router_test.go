package router

import (
	"encoding/json"
	"testing"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

func TestResolvePassthroughFallback(t *testing.T) {
	config.ReplaceModels(nil)
	defer config.ReplaceModels(nil)

	oldMode := config.Get().PassthroughMode
	config.Get().PassthroughMode = "disabled"
	defer func() { config.Get().PassthroughMode = oldMode }()

	if res := Resolve("unknown-model", config.ProtocolChat); !res.NotFound {
		t.Fatalf("expected NotFound in strict mode, got NotFound=%v", res.NotFound)
	}

	config.Get().PassthroughMode = "go"
	res := Resolve("unknown-model", config.ProtocolChat)
	if !res.IsPassthrough || res.Route.ID != "unknown-model" || res.Route.Protocol != config.ProtocolChat {
		t.Fatalf("unexpected passthrough result: %+v", res)
	}
}

func TestResolveModelMapping(t *testing.T) {
	config.RegisterModelMapping("alias-model", "real-model")
	defer config.RemoveModelMapping("alias-model")

	config.RegisterModel(config.ModelRoute{
		ID: "real-model", Name: "Real Model", Upstream: config.UpstreamGo,
		Protocol: config.ProtocolChat, RealModel: "real-model", Group: "go",
	})
	defer config.RemoveModel("real-model")

	res := Resolve("alias-model", config.ProtocolChat)
	if res.IsPassthrough || res.Route.ID != "real-model" {
		t.Fatalf("expected mapped real-model, got %+v", res)
	}
}

func TestBuildEndpointURLNoDoublePrefix(t *testing.T) {
	cases := []struct {
		base, model, action string
		proto               config.Protocol
		want                string
	}{
		{"https://opencode.ai/inference/go/openai/v1", "m", "", config.ProtocolChat, "https://opencode.ai/inference/go/openai/v1/chat/completions"},
		{"https://ollama.com", "m", "", config.ProtocolChat, "https://ollama.com/v1/chat/completions"},
		{"https://opencode.ai/inference/openai/v1/", "m", "", config.ProtocolResponses, "https://opencode.ai/inference/openai/v1/responses"},
		{"https://opencode.ai/inference/go/anthropic/v1", "m", "", config.ProtocolMessages, "https://opencode.ai/inference/go/anthropic/v1/messages"},
		{"https://opencode.ai/inference/go/openai/v1", "m", "", config.ProtocolEmbeddings, "https://opencode.ai/inference/go/openai/v1/embeddings"},
		{"https://opencode.ai/inference/go/systemone/v1", "jev-1.14", "", config.ProtocolSystemOne, "https://opencode.ai/inference/go/systemone/v1/systemone"},
		{"https://opencode.ai/inference/go/google/v1beta", "gemini-4-argon", "streamGenerateContent", config.ProtocolGenerateContent, "https://opencode.ai/inference/go/google/v1beta/models/gemini-4-argon:streamGenerateContent"},
	}
	for _, tc := range cases {
		got, err := BuildEndpointURL(tc.base, tc.proto, tc.model, tc.action)
		if err != nil {
			t.Fatalf("BuildEndpointURL(%s, %s) failed: %v", tc.base, tc.proto, err)
		}
		if got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

func TestPlanChannelProtocolMatchingAndRejections(t *testing.T) {
	defer config.ResetForTest(nil)
	config.ResetForTest(&config.Config{
		InferenceBaseURL: "https://opencode.ai/inference",
		GoBaseURL:        "https://opencode.ai/inference/go",
		ZenBaseURL:       "https://opencode.ai/inference",
		OllamaBaseURL:    "https://ollama.com",
	})

	geminiRoute := config.ModelRoute{
		ID:        "gemini-4-argon",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolInteractions,
		RealModel: "gemini-4-argon",
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				RealModel:      "gemini-4-argon",
				Protocol:       config.ProtocolInteractions,
				RecommendedAPI: "interactions",
				Endpoints: map[string]config.TargetEndpoint{
					"generate-content": {
						Protocol: config.ProtocolGenerateContent,
						BaseURL:  "https://opencode.ai/inference/go/google/v1beta",
					},
					"interactions": {
						Protocol: config.ProtocolInteractions,
						BaseURL:  "https://opencode.ai/inference/go/google/v1beta",
					},
				},
			},
		},
	}

	// Native Gemini generateContent succeeds on /v1beta:
	pGem := PlanChannel(geminiRoute, config.UpstreamGo, config.ProtocolGenerateContent, "generateContent")
	if !pGem.Supported || pGem.CrossProtocol || pGem.TargetURL != "https://opencode.ai/inference/go/google/v1beta/models/gemini-4-argon:generateContent" {
		t.Fatalf("unexpected Gemini plan: %+v", pGem)
	}

	// Cross-protocol Chat -> Gemini interactions/generate-content MUST be rejected cleanly:
	pChatToGem := PlanChannel(geminiRoute, config.UpstreamGo, config.ProtocolChat, "")
	if pChatToGem.Supported {
		t.Fatalf("expected Chat -> Gemini IR conversion rejected, got %+v", pChatToGem)
	}

	// Multi-endpoint route prefers same-protocol passthrough over cross-protocol conversion:
	claudeRoute := config.ModelRoute{
		ID:        "claude-haiku-5-5",
		ModelType: "chat",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolMessages,
		RealModel: "claude-haiku-5-5",
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				RealModel: "claude-haiku-5-5",
				Protocol:  config.ProtocolMessages,
				Endpoints: map[string]config.TargetEndpoint{
					"messages":         {Protocol: config.ProtocolMessages, BaseURL: "https://opencode.ai/inference/go/anthropic/v1"},
					"chat-completions": {Protocol: config.ProtocolChat, BaseURL: "https://opencode.ai/inference/go/openai/v1"},
				},
			},
		},
	}
	pSame := PlanChannel(claudeRoute, config.UpstreamGo, config.ProtocolChat, "")
	if !pSame.Supported || pSame.CrossProtocol || pSame.TargetProtocol != config.ProtocolChat {
		t.Fatalf("expected same-protocol preference, got %+v", pSame)
	}

	// Model supporting only interactions (no generate-content) must NOT satisfy :generateContent:
	interactionsOnly := config.ModelRoute{
		ID:        "interactions-only",
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  config.ProtocolInteractions,
		RealModel: "interactions-only",
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo: {
				Protocol: config.ProtocolInteractions,
				Endpoints: map[string]config.TargetEndpoint{
					"interactions": {Protocol: config.ProtocolInteractions, BaseURL: "https://opencode.ai/inference/go/google/v1beta"},
				},
			},
		},
	}
	if p := PlanChannel(interactionsOnly, config.UpstreamGo, config.ProtocolGenerateContent, "generateContent"); p.Supported {
		t.Fatalf("interactions must not masquerade as generate-content: %+v", p)
	}
}

func TestRewriteRequestModelAndStreamUsage(t *testing.T) {
	out, ok := RewriteRequestModel([]byte(`{"model":"a"}`), "b")
	if !ok {
		t.Fatal("RewriteRequestModel failed")
	}
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if m["model"] != "b" {
		t.Fatalf("model = %v", m["model"])
	}

	if _, ok := EnableRequestStreamUsage([]byte(`{"model":"a"}`), config.ProtocolChat, true); !ok {
		t.Fatal("EnableRequestStreamUsage failed")
	}
	if _, ok := EnableRequestStreamUsage([]byte(`{"model":"a"}`), config.ProtocolMessages, true); ok {
		t.Fatal("should skip non-chat")
	}
}
