package router

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

// Resolution is the result of resolving a client-facing model id to its route.
type Resolution struct {
	Route         config.ModelRoute
	IsPassthrough bool
	NotFound      bool
}

// ChannelPlan describes the verified upstream endpoint and conversion requirement
// for attempting a model on one specific channel.
type ChannelPlan struct {
	Channel        config.Upstream
	TargetProtocol config.Protocol
	CrossProtocol  bool
	Supported      bool
	RejectReason   string
	TargetURL      string
	BaseURL        string
}

// Resolve maps a client-facing model id (after alias lookup) to its ModelRoute.
func Resolve(model string, inbound config.Protocol) Resolution {
	if mapped, ok := config.LookupModelMapping(model); ok {
		log.Printf("model mapping applied: %q -> %q", model, mapped)
		model = mapped
	}

	route, found := config.LookupModel(model)
	if found {
		return Resolution{Route: route}
	}

	mode := config.Get().PassthroughMode
	if mode == "go" {
		return Resolution{Route: passthroughRoute(model, inbound), IsPassthrough: true}
	}
	return Resolution{NotFound: true}
}

func passthroughRoute(model string, inbound config.Protocol) config.ModelRoute {
	id := strings.TrimSpace(model)
	if id == "" {
		id = "passthrough"
	}
	mType := "chat"
	switch inbound {
	case config.ProtocolEmbeddings:
		mType = "embedding"
	case config.ProtocolSystemOne:
		mType = "decision"
	}
	return config.ModelRoute{
		ID:        id,
		Name:      id,
		ModelType: mType,
		Upstream:  config.UpstreamGo,
		Upstreams: []config.Upstream{config.UpstreamGo},
		Protocol:  inbound,
		RealModel: model,
		Group:     "go",
	}
}

// PlanChannel determines whether channel u supports inbound protocol directly
// (same-protocol passthrough) or via supported IR conversion (Chat/Messages/Responses),
// and computes the exact SSRF-validated upstream target URL.
func PlanChannel(route config.ModelRoute, u config.Upstream, inbound config.Protocol, geminiAction string) ChannelPlan {
	plan := ChannelPlan{Channel: u}

	// Native passthrough-only endpoints never perform cross-protocol conversion.
	switch inbound {
	case config.ProtocolEmbeddings, config.ProtocolSystemOne, config.ProtocolGenerateContent:
		if !channelSupportsExactEndpoint(route, u, inbound) {
			plan.RejectReason = fmt.Sprintf("model %q on channel %s does not support protocol %s", route.ID, u, inbound)
			return plan
		}
		plan.TargetProtocol = inbound
		plan.CrossProtocol = false
	case config.ProtocolChat, config.ProtocolMessages, config.ProtocolResponses:
		// Same-protocol passthrough always wins when channel advertises matching endpoint.
		if _, hasExact := route.TargetEndpoint(u, inbound); hasExact {
			plan.TargetProtocol = inbound
			plan.CrossProtocol = false
		} else {
			tgtProto := effectiveChannelTargetProto(route, u)
			if tgtProto == inbound {
				plan.TargetProtocol = inbound
				plan.CrossProtocol = false
			} else if isIRConvertibleProtocol(tgtProto) {
				plan.TargetProtocol = tgtProto
				plan.CrossProtocol = true
			} else {
				plan.RejectReason = fmt.Sprintf("model %q on channel %s uses protocol %s; cross-protocol IR conversion from %s is unsupported", route.ID, u, tgtProto, inbound)
				return plan
			}
		}
	default:
		plan.RejectReason = fmt.Sprintf("unsupported inbound protocol %q", inbound)
		return plan
	}

	realModel := route.TargetRealModel(u)
	baseURL := resolveBaseURL(route, u, plan.TargetProtocol)
	targetURL, err := BuildEndpointURL(baseURL, plan.TargetProtocol, realModel, geminiAction)
	if err != nil {
		plan.RejectReason = err.Error()
		return plan
	}
	if _, err := upstream.ValidateUpstreamURL(targetURL); err != nil {
		plan.RejectReason = fmt.Sprintf("unsafe upstream URL rejected: %v", err)
		return plan
	}
	plan.BaseURL = baseURL
	plan.TargetURL = targetURL
	plan.Supported = true
	return plan
}

func channelSupportsExactEndpoint(route config.ModelRoute, u config.Upstream, proto config.Protocol) bool {
	if _, ok := route.TargetEndpoint(u, proto); ok {
		return true
	}
	// Manual/custom routes without explicit Endpoints map fall back to configured protocol.
	if tgt, ok := route.Targets[u]; ok {
		if len(tgt.Endpoints) > 0 {
			return false
		}
		if tgt.Protocol != "" {
			return tgt.Protocol == proto
		}
	}
	return route.TargetProtocol(u) == proto
}

func effectiveChannelTargetProto(route config.ModelRoute, u config.Upstream) config.Protocol {
	tgtProto := route.TargetProtocol(u)
	if isIRConvertibleProtocol(tgtProto) {
		return tgtProto
	}
	// If recommended_api isn't IR-convertible (e.g. "interactions"), see if channel
	// explicitly exposes an IR-convertible endpoint such as "chat-completions".
	for _, candidate := range []config.Protocol{config.ProtocolChat, config.ProtocolMessages, config.ProtocolResponses} {
		if _, ok := route.TargetEndpoint(u, candidate); ok {
			return candidate
		}
	}
	return tgtProto
}

func isIRConvertibleProtocol(p config.Protocol) bool {
	return p == config.ProtocolChat || p == config.ProtocolMessages || p == config.ProtocolResponses
}

func resolveBaseURL(route config.ModelRoute, u config.Upstream, targetProto config.Protocol) string {
	if specific := route.TargetBaseURL(u, targetProto); specific != "" {
		// In unit tests or self-hosted deployments overriding GO_BASE_URL / ZEN_BASE_URL
		// to a local mock server or custom mirror, check if configured channel base URL
		// overrides the official opencode.ai inference host.
		return applyChannelBaseOverride(specific, u)
	}
	return config.BaseURLFor(u)
}

func applyChannelBaseOverride(advertisedURL string, u config.Upstream) string {
	adv := strings.TrimRight(strings.TrimSpace(advertisedURL), "/")
	cfgBase := strings.TrimRight(strings.TrimSpace(config.BaseURLFor(u)), "/")
	if cfgBase == "" {
		return adv
	}
	// Keep official opencode.ai URLs intact unless operator explicitly pointed
	// GO_BASE_URL / ZEN_BASE_URL at a non-opencode.ai server (e.g. proxy or test server).
	if au, err := url.Parse(adv); err == nil {
		if cu, err2 := url.Parse(cfgBase); err2 == nil {
			if !strings.EqualFold(cu.Hostname(), "opencode.ai") && !strings.HasSuffix(strings.ToLower(cu.Hostname()), ".opencode.ai") {
				return cfgBase
			}
			_ = au
		}
	}
	return adv
}

// BuildEndpointURL joins baseURL and the explicit relative endpoint path without
// producing duplicate /v1 or /v1beta prefixes.
func BuildEndpointURL(baseURL string, proto config.Protocol, realModel, geminiAction string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return "", fmt.Errorf("empty base URL for protocol %s", proto)
	}

	switch proto {
	case config.ProtocolChat:
		if strings.HasSuffix(base, "/v1") {
			return base + "/chat/completions", nil
		}
		return base + "/v1/chat/completions", nil
	case config.ProtocolResponses:
		if strings.HasSuffix(base, "/v1") {
			return base + "/responses", nil
		}
		return base + "/v1/responses", nil
	case config.ProtocolMessages:
		if strings.HasSuffix(base, "/v1") {
			return base + "/messages", nil
		}
		return base + "/v1/messages", nil
	case config.ProtocolEmbeddings:
		if strings.HasSuffix(base, "/v1") {
			return base + "/embeddings", nil
		}
		return base + "/v1/embeddings", nil
	case config.ProtocolSystemOne:
		if strings.HasSuffix(base, "/systemone/v1") || strings.HasSuffix(base, "/v1") {
			return base + "/systemone", nil
		}
		return base + "/systemone/v1/systemone", nil
	case config.ProtocolGenerateContent:
		action := strings.TrimSpace(geminiAction)
		if action == "" {
			action = "generateContent"
		}
		if strings.TrimSpace(realModel) == "" {
			return "", fmt.Errorf("model id is required for generate-content endpoint")
		}
		escapedModel := url.PathEscape(strings.TrimSpace(realModel))
		if strings.HasSuffix(base, "/v1beta") || strings.HasSuffix(base, "/v1") {
			return base + "/models/" + escapedModel + ":" + action, nil
		}
		return base + "/v1beta/models/" + escapedModel + ":" + action, nil
	default:
		return "", fmt.Errorf("unsupported endpoint protocol %q", proto)
	}
}

// RewriteRequestModel replaces the top-level "model" field in body with realModel.
func RewriteRequestModel(body []byte, realModel string) ([]byte, bool) {
	if realModel == "" {
		return body, false
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return body, false
	}
	m["model"] = realModel
	out, err := json.Marshal(m)
	if err != nil {
		return body, false
	}
	return out, true
}

// EnableRequestStreamUsage injects stream_options.include_usage=true for streaming Chat requests.
func EnableRequestStreamUsage(body []byte, proto config.Protocol, stream bool) ([]byte, bool) {
	if !stream || proto != config.ProtocolChat {
		return body, false
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return body, false
	}
	opts := objectField(m, "stream_options")
	if opts == nil {
		opts = map[string]any{}
	}
	opts["include_usage"] = true
	m["stream_options"] = opts
	out, err := json.Marshal(m)
	if err != nil {
		return body, false
	}
	return out, true
}

func objectField(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}
