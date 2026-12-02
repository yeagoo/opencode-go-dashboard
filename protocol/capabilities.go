package protocol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

// ConvertOptions supplies route-level encoding hints such as compatibility.reasoning_field.
type ConvertOptions struct {
	ModelRoute     config.ModelRoute
	Upstream       config.Upstream
	ReasoningField string
}

// CapabilityError represents an explicit preflight capability or state rejection (422).
type CapabilityError struct {
	HTTPStatus int
	Code       string
	Message    string
}

func (e *CapabilityError) Error() string {
	return e.Message
}

type advertisedCapabilities struct {
	ToolCall   *bool `json:"toolcall,omitempty"`
	Attachment *bool `json:"attachment,omitempty"`
	Reasoning  *bool `json:"reasoning,omitempty"`
}

// PreflightCheck verifies that sending rawBody across protocols or against a channel's
// advertised model capabilities will not silently drop state, built-in server tools,
// or required media/tool capabilities.
func PreflightCheck(route config.ModelRoute, u config.Upstream, inbound, target config.Protocol, rawBody []byte) *CapabilityError {
	if len(rawBody) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBody, &doc); err != nil || doc == nil {
		return nil
	}

	cross := inbound != target

	// 1. Stateful previous_response_id cannot be translated across protocols.
	if cross && inbound == config.ProtocolResponses {
		if prevID, _ := doc["previous_response_id"].(string); strings.TrimSpace(prevID) != "" {
			return &CapabilityError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "unsupported_capability",
				Message:    "stateful previous_response_id requires a native /v1/responses channel and cannot be converted across protocols",
			}
		}
	}

	// 2. Reject non-function server/built-in tools when cross-protocol conversion is needed
	// instead of silently dropping tools like web_search, file_search, or code_interpreter.
	hasAnyTool := false
	if rawTools, ok := doc["tools"].([]any); ok && len(rawTools) > 0 {
		hasAnyTool = true
		if cross {
			for _, rawTool := range rawTools {
				tm, ok := rawTool.(map[string]any)
				if !ok {
					continue
				}
				typ, _ := tm["type"].(string)
				typ = strings.ToLower(strings.TrimSpace(typ))
				if typ != "" && typ != "function" && typ != "custom" {
					return &CapabilityError{
						HTTPStatus: http.StatusUnprocessableEntity,
						Code:       "unsupported_capability",
						Message:    fmt.Sprintf("built-in server tool %q cannot be translated from %s to %s", typ, inbound, target),
					}
				}
			}
		}
	}

	// 3. Enforce explicit model false-capability rejections if metadata advertises them.
	caps := mergeAdvertisedCapabilities(route, u, target)
	if caps.ToolCall != nil && !*caps.ToolCall && hasAnyTool {
		return &CapabilityError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "unsupported_capability",
			Message:    fmt.Sprintf("model %q on channel %s does not support tool calls", route.ID, u),
		}
	}
	if caps.Attachment != nil && !*caps.Attachment && requestHasImageAttachment(doc) {
		return &CapabilityError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "unsupported_capability",
			Message:    fmt.Sprintf("model %q on channel %s does not support image/attachment inputs", route.ID, u),
		}
	}

	return nil
}

// HasStatefulConstraint reports whether rawBody carries provider/key-bound conversation state
// that must never silently fail over across incompatible keys or channels.
func HasStatefulConstraint(inbound config.Protocol, rawBody []byte) (bool, string) {
	if len(rawBody) == 0 {
		return false, ""
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBody, &doc); err != nil || doc == nil {
		return false, ""
	}
	if inbound == config.ProtocolResponses {
		if prevID, _ := doc["previous_response_id"].(string); strings.TrimSpace(prevID) != "" {
			return true, "previous_response_id"
		}
	}
	if inbound == config.ProtocolMessages {
		if msgs, ok := doc["messages"].([]any); ok {
			for _, mAny := range msgs {
				mm, _ := mAny.(map[string]any)
				blocks, _ := mm["content"].([]any)
				for _, bAny := range blocks {
					bm, _ := bAny.(map[string]any)
					typ, _ := bm["type"].(string)
					switch typ {
					case "thinking":
						if sig, _ := bm["signature"].(string); strings.TrimSpace(sig) != "" {
							return true, "thinking_signature"
						}
					case "redacted_thinking":
						if data, _ := bm["data"].(string); strings.TrimSpace(data) != "" {
							return true, "redacted_thinking"
						}
					}
				}
			}
		}
	}
	return false, ""
}

func mergeAdvertisedCapabilities(route config.ModelRoute, u config.Upstream, targetProto config.Protocol) advertisedCapabilities {
	var merged advertisedCapabilities
	applyJSON := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "{}" || raw == "null" {
			return
		}
		var c advertisedCapabilities
		if json.Unmarshal([]byte(raw), &c) != nil {
			return
		}
		if c.ToolCall != nil {
			merged.ToolCall = c.ToolCall
		}
		if c.Attachment != nil {
			merged.Attachment = c.Attachment
		}
		if c.Reasoning != nil {
			merged.Reasoning = c.Reasoning
		}
	}
	applyJSON(route.CapabilitiesJSON)
	if ep, ok := route.TargetEndpoint(u, targetProto); ok && len(ep.Capabilities) > 0 {
		applyJSON(string(ep.Capabilities))
	}
	return merged
}

func requestHasImageAttachment(doc map[string]any) bool {
	var checkParts func(v any) bool
	checkParts = func(v any) bool {
		switch x := v.(type) {
		case []any:
			for _, item := range x {
				if checkParts(item) {
					return true
				}
			}
		case map[string]any:
			if typ, _ := x["type"].(string); typ == "image" || typ == "image_url" || typ == "input_image" {
				return true
			}
			if content, ok := x["content"]; ok && checkParts(content) {
				return true
			}
		}
		return false
	}
	return checkParts(doc["messages"]) || checkParts(doc["input"])
}

// ConvertRequestWithOptions decodes a request body and encodes it for target with channel hints.
func ConvertRequestWithOptions(from, to config.Protocol, data []byte, opts ConvertOptions) ([]byte, error) {
	if from == to {
		return data, nil
	}
	ir, err := decodeRequest(from, data)
	if err != nil {
		return nil, fmt.Errorf("convert request: %w", err)
	}
	if opts.ReasoningField != "" {
		ir.ReasoningField = opts.ReasoningField
	}
	out, err := encodeRequest(to, ir)
	if err != nil {
		return nil, fmt.Errorf("convert request: %w", err)
	}
	return out, nil
}

// ConvertResponseWithOptions decodes a non-streaming response and encodes it with target options.
func ConvertResponseWithOptions(from, to config.Protocol, data []byte, opts ConvertOptions) ([]byte, error) {
	if from == to {
		return data, nil
	}
	ir, err := decodeResponse(from, data)
	if err != nil {
		return nil, fmt.Errorf("convert response: %w", err)
	}
	if to == config.ProtocolChat && opts.ReasoningField != "" {
		out, err := EncodeChatResponseWithOptions(ir, opts.ReasoningField)
		if err != nil {
			return nil, fmt.Errorf("convert response: %w", err)
		}
		return out, nil
	}
	out, err := encodeResponse(to, ir)
	if err != nil {
		return nil, fmt.Errorf("convert response: %w", err)
	}
	return out, nil
}
