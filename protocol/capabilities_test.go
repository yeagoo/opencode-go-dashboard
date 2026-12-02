package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

func TestPreflightCheckStateAndServerTools(t *testing.T) {
	route := config.ModelRoute{
		ID:       "strict-model",
		Upstream: config.UpstreamGo,
		CapabilitiesJSON: `{
			"toolcall": false,
			"attachment": false
		}`,
	}

	// 1. Cross-protocol previous_response_id rejected
	prevRespBody := []byte(`{"model":"gpt-5","input":"next","previous_response_id":"resp_abc"}`)
	if ce := PreflightCheck(route, config.UpstreamGo, config.ProtocolResponses, config.ProtocolChat, prevRespBody); ce == nil || ce.HTTPStatus != 422 {
		t.Fatalf("expected 422 on cross-protocol previous_response_id, got %#v", ce)
	}
	if ce := PreflightCheck(config.ModelRoute{ID: "m"}, config.UpstreamGo, config.ProtocolResponses, config.ProtocolResponses, prevRespBody); ce != nil {
		t.Fatalf("expected same-protocol previous_response_id allowed, got %#v", ce)
	}

	// 2. Cross-protocol server built-in tools rejected loudly instead of silently dropped
	for _, srvTool := range []string{"web_search", "web_search_preview", "file_search", "code_interpreter", "computer_use_preview", "mcp"} {
		body := []byte(`{"model":"m","input":"hi","tools":[{"type":"` + srvTool + `"}]}`)
		if ce := PreflightCheck(config.ModelRoute{ID: "m"}, config.UpstreamGo, config.ProtocolResponses, config.ProtocolChat, body); ce == nil || ce.HTTPStatus != 422 {
			t.Fatalf("expected 422 on server tool %s across protocols, got %#v", srvTool, ce)
		}
		if ce := PreflightCheck(config.ModelRoute{ID: "m"}, config.UpstreamGo, config.ProtocolResponses, config.ProtocolResponses, body); ce != nil {
			t.Fatalf("expected server tool %s allowed on native protocol, got %#v", srvTool, ce)
		}
	}

	// 3. Explicit false capability flags in CapabilitiesJSON enforce rejection
	fnToolBody := []byte(`{"model":"strict-model","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{}}}]}`)
	if ce := PreflightCheck(route, config.UpstreamGo, config.ProtocolChat, config.ProtocolChat, fnToolBody); ce == nil || !strings.Contains(ce.Message, "tool calls") {
		t.Fatalf("expected toolcall capability rejection, got %#v", ce)
	}

	imgBody := []byte(`{"model":"strict-model","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`)
	if ce := PreflightCheck(route, config.UpstreamGo, config.ProtocolChat, config.ProtocolChat, imgBody); ce == nil || !strings.Contains(ce.Message, "image") {
		t.Fatalf("expected attachment capability rejection, got %#v", ce)
	}
}

func TestMessagesThinkingSignatureRedactedAndCacheControlPreserved(t *testing.T) {
	raw := []byte(`{
		"model": "claude-opus-4-6",
		"max_tokens": 4096,
		"thinking": {"type": "enabled", "budget_tokens": 2048},
		"system": [
			{"type": "text", "text": "sys-prompt", "cache_control": {"type": "ephemeral", "ttl": "1h"}}
		],
		"tools": [
			{"name": "read_file", "input_schema": {"type": "object"}, "cache_control": {"type": "ephemeral", "ttl": "5m"}}
		],
		"messages": [
			{"role": "user", "content": [{"type": "text", "text": "hello", "cache_control": {"type": "ephemeral", "ttl": "5m"}}]},
			{"role": "assistant", "content": [
				{"type": "thinking", "thinking": "deep thought", "signature": "sig_123"},
				{"type": "redacted_thinking", "data": "enc_blob_xyz"},
				{"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"path": "a.go"}}
			]}
		]
	}`)

	ir, err := DecodeMessagesRequest(raw)
	if err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	if ok, reason := HasStatefulConstraint(config.ProtocolMessages, raw); !ok || reason != "thinking_signature" {
		t.Fatalf("expected stateful thinking_signature detection, got (%v, %q)", ok, reason)
	}
	out, err := EncodeMessagesRequest(ir)
	if err != nil {
		t.Fatalf("encode messages: %v", err)
	}

	outStr := string(out)
	for _, want := range []string{
		`"signature":"sig_123"`,
		`"type":"redacted_thinking"`,
		`"data":"enc_blob_xyz"`,
		`"ttl":"1h"`,
		`"ttl":"5m"`,
		`"budget_tokens":2048`,
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("missing %s in roundtripped Messages JSON: %s", want, outStr)
		}
	}

	// Verify exact block order: thinking -> redacted_thinking -> tool_use
	var decoded struct {
		Messages []struct {
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("unmarshal encoded messages: %v", err)
	}
	asstBlocks := decoded.Messages[1].Content
	if len(asstBlocks) != 3 || asstBlocks[0].Type != "thinking" || asstBlocks[1].Type != "redacted_thinking" || asstBlocks[2].Type != "tool_use" {
		t.Fatalf("assistant block order violated: %#v", asstBlocks)
	}
}

func TestChatDynamicReasoningFieldRoundtripAndStreaming(t *testing.T) {
	// Decode Chat request using non-standard "reasoning" / "reasoning_text" fields
	chatReq := []byte(`{
		"model": "gpt-5",
		"prompt_cache_key": "sess-cache-9",
		"messages": [
			{"role": "assistant", "reasoning": "step1", "content": "answer1"}
		]
	}`)
	ir, err := DecodeChatRequest(chatReq)
	if err != nil {
		t.Fatalf("decode chat: %v", err)
	}
	if ir.PromptCacheKey != "sess-cache-9" || thinkingText(ir.Messages[0]) != "step1" {
		t.Fatalf("unexpected decoded IR: %#v", ir)
	}

	// Cross-protocol Messages -> Chat with custom reasoning_field = "reasoning"
	msgResp := []byte(`{"id":"msg_1","type":"message","role":"assistant","model":"m","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"reason-A","signature":"s"},{"type":"text","text":"final"}]}`)
	outResp, err := ConvertResponseWithOptions(config.ProtocolMessages, config.ProtocolChat, msgResp, ConvertOptions{
		ReasoningField: "reasoning",
	})
	if err != nil {
		t.Fatalf("convert response with reasoning field: %v", err)
	}
	if !strings.Contains(string(outResp), `"reasoning":"reason-A"`) || strings.Contains(string(outResp), `"reasoning_content"`) {
		t.Fatalf("expected dynamic reasoning field output, got: %s", string(outResp))
	}

	// Cross-protocol SSE Messages -> Chat with reasoning_text + signature_delta + mid-stream error
	upstreamSSE := strings.Join([]string{
		`data: {"type":"message_start","message":{"id":"msg_2","model":"m"}}`,
		``,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}`,
		``,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"chain"}}`,
		``,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_end"}}`,
		``,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hi"}}`,
		``,
	}, "\n")
	var dst bytes.Buffer
	_, err = StreamConvertIncrementalWithOptions(
		"messages", "chat",
		nil,
		strings.NewReader(upstreamSSE),
		&dst, nil, nil,
		ConvertOptions{ReasoningField: "reasoning_text"},
	)
	if err == nil {
		t.Fatalf("expected truncated stream error")
	}
	sseOut := dst.String()
	if !strings.Contains(sseOut, `"reasoning_text":"chain"`) {
		t.Fatalf("expected dynamic reasoning_text in Chat SSE delta, got:\n%s", sseOut)
	}
	if strings.Contains(sseOut, "[DONE]") {
		t.Fatalf("must NOT emit [DONE] on truncated SSE stream:\n%s", sseOut)
	}
	if !strings.Contains(sseOut, `"type":"stream_error"`) {
		t.Fatalf("expected explicit stream_error event on committed stream error:\n%s", sseOut)
	}
	_ = errors.New("ok")
}
