package protocol

import (
	"bytes"
	"fmt"
	"io"
)

// ChatStreamDecoder reads an OpenAI Chat Completions SSE stream and emits
// IRStreamEvents via the callback.
func ChatStreamDecoder(r io.Reader, onEvent func(*IRStreamEvent) error) error {
	terminalSeen := false
	err := decodeSSEDataFrames(r, func(_ string, payload []byte) (bool, error) {
		if bytes.Equal(payload, []byte("[DONE]")) {
			terminalSeen = true
			return true, nil
		}
		ev, decErr := DecodeChatStreamChunk(payload)
		if decErr != nil {
			return false, fmt.Errorf("chat stream: malformed data payload: %w", decErr)
		}
		if cbErr := onEvent(ev); cbErr != nil {
			return false, cbErr
		}
		if ev.Choice != nil && ev.Choice.FinishReason != "" {
			terminalSeen = true
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	if !terminalSeen {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// ChatStreamEncoder writes IRStreamEvents as OpenAI Chat Completions SSE lines.
type ChatStreamEncoder struct {
	w              io.Writer
	ReasoningField string
}

func NewChatStreamEncoder(w io.Writer) *ChatStreamEncoder {
	return &ChatStreamEncoder{w: w}
}

func (e *ChatStreamEncoder) WriteEvent(ev *IRStreamEvent) error {
	data, err := EncodeChatStreamChunkWithOptions(ev, e.ReasoningField)
	if err != nil {
		return err
	}
	_, err = e.w.Write(append(append([]byte("data: "), data...), '\n', '\n'))
	return err
}

func (e *ChatStreamEncoder) WriteDone() error {
	_, err := e.w.Write([]byte("data: [DONE]\n\n"))
	return err
}

// DecodeChatSSE reads an OpenAI Chat SSE stream into a full IRResponse (buffered).
func DecodeChatSSE(r io.Reader) (*IRResponse, error) {
	resp := &IRResponse{}
	var msg IRMessage
	var finishReason string

	err := ChatStreamDecoder(r, func(ev *IRStreamEvent) error {
		if ev.Response != nil && ev.Response.Usage != nil {
			resp.Usage = ev.Response.Usage
		}
		if ev.Choice == nil {
			return nil
		}
		ch := ev.Choice
		if ch.Delta != nil {
			if ch.Delta.Text != "" {
				msg.Text += ch.Delta.Text
				msg.Content = appendTextContent(msg.Content, ch.Delta.Text)
			}
			for _, c := range ch.Delta.Content {
				switch c.Type {
				case "thinking":
					msg.Content = appendThinkingContent(msg.Content, c.Text)
				case "text":
					if c.Text != "" && ch.Delta.Text == "" {
						msg.Text += c.Text
						msg.Content = appendTextContent(msg.Content, c.Text)
					}
				}
			}
			if len(ch.Delta.ToolCalls) > 0 {
				tc := ch.Delta.ToolCalls[0]
				idx := tc.Index
				for len(msg.ToolCalls) <= idx {
					msg.ToolCalls = append(msg.ToolCalls, IRToolCall{})
				}
				if tc.ID != "" {
					msg.ToolCalls[idx].ID = tc.ID
				}
				if tc.Name != "" {
					msg.ToolCalls[idx].Name = tc.Name
				}
				if tc.Arguments != "" {
					msg.ToolCalls[idx].Arguments += tc.Arguments
				}
			}
		}
		if ch.FinishReason != "" {
			finishReason = ch.FinishReason
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	msg.Role = "assistant"
	msg.ToolCalls = cleanIRToolCalls(msg.ToolCalls)
	resp.Choices = []IRChoice{{Index: 0, Message: &msg, FinishReason: finishReason}}
	return resp, nil
}
