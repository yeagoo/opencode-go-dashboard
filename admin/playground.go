package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/router"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

func refreshAllQuotas(c *gin.Context) {
	qCtx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	results := SyncGoChannelQuotas(qCtx, picker)
	c.JSON(http.StatusOK, gin.H{
		"checked": len(results),
		"results": results,
	})
}

func playgroundChat(c *gin.Context) {
	var body struct {
		Model     string `json:"model" binding:"required"`
		Channel   string `json:"channel"`
		Protocol  string `json:"protocol"`
		Prompt    string `json:"prompt" binding:"required"`
		MaxTokens int    `json:"max_tokens"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	modelID := strings.TrimSpace(body.Model)
	prompt := strings.TrimSpace(body.Prompt)
	maxTok := body.MaxTokens
	if maxTok <= 0 || maxTok > 8192 {
		maxTok = 512
	}

	inbound := config.Protocol(strings.ToLower(strings.TrimSpace(body.Protocol)))
	switch inbound {
	case "", config.ProtocolChat:
		inbound = config.ProtocolChat
	case config.ProtocolMessages, config.ProtocolResponses, config.ProtocolGenerateContent:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported protocol for playground"})
		return
	}

	res := router.Resolve(modelID, inbound)
	if res.NotFound {
		c.JSON(http.StatusNotFound, gin.H{"error": "model not found: " + modelID})
		return
	}
	route := res.Route

	chosenChannel := config.Upstream(strings.ToLower(strings.TrimSpace(body.Channel)))
	if chosenChannel != "" {
		if !config.IsValidUpstream(chosenChannel) || !routeSupportsChannel(route, chosenChannel) {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("channel %q is not configured for model %q", chosenChannel, route.ID)})
			return
		}
	} else {
		if len(route.Upstreams) > 0 {
			chosenChannel = route.Upstreams[0]
		} else {
			chosenChannel = route.Upstream
		}
	}
	if chosenChannel == "" {
		chosenChannel = config.UpstreamGo
	}

	plan := router.PlanChannel(route, chosenChannel, inbound, "generateContent")
	if !plan.Supported {
		// Fall back cleanly to channel's native protocol if inbound wasn't forced compatible.
		if body.Protocol == "" {
			native := route.TargetProtocol(chosenChannel)
			if native == "" {
				native = route.Protocol
			}
			if native != "" {
				plan = router.PlanChannel(route, chosenChannel, native, "generateContent")
			}
		}
	}
	if !plan.Supported {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": plan.RejectReason})
		return
	}
	if _, err := upstream.ValidateUpstreamURL(plan.TargetURL); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "invalid upstream URL: " + err.Error()})
		return
	}

	group := route.ResolveUpstreamGroup(chosenChannel)
	key, err := picker.Pick(group)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "no healthy key available for channel " + group})
		return
	}

	realModel := route.TargetRealModel(chosenChannel)
	if realModel == "" {
		realModel = route.ID
	}

	var payload any
	switch plan.TargetProtocol {
	case config.ProtocolMessages:
		payload = map[string]any{
			"model":      realModel,
			"max_tokens": maxTok,
			"messages":   []map[string]any{{"role": "user", "content": prompt}},
		}
	case config.ProtocolResponses:
		payload = map[string]any{
			"model":             realModel,
			"input":             prompt,
			"max_output_tokens": maxTok,
		}
	case config.ProtocolGenerateContent:
		payload = map[string]any{
			"contents": []map[string]any{{
				"role":  "user",
				"parts": []map[string]any{{"text": prompt}},
			}},
		}
	default:
		payload = map[string]any{
			"model":      realModel,
			"max_tokens": maxTok,
			"messages":   []map[string]any{{"role": "user", "content": prompt}},
		}
	}
	reqBytes, _ := json.Marshal(payload)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, plan.TargetURL, bytes.NewReader(reqBytes))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if chosenChannel == config.UpstreamOllama {
		req.Header.Set("Authorization", "Bearer "+key.Value)
	} else {
		switch plan.TargetProtocol {
		case config.ProtocolMessages:
			req.Header.Set("x-api-key", key.Value)
		case config.ProtocolGenerateContent:
			req.Header.Set("x-goog-api-key", key.Value)
		default:
			req.Header.Set("Authorization", "Bearer "+key.Value)
		}
	}
	if plan.TargetProtocol == config.ProtocolMessages {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	if chosenChannel == config.UpstreamGo &&
		plan.TargetProtocol != config.ProtocolEmbeddings &&
		plan.TargetProtocol != config.ProtocolSystemOne {
		req.Header.Set("x-opencode-session", "admin-playground")
	}
	if cfg := config.Get(); cfg != nil && cfg.GatewayUA != "" {
		req.Header.Set("User-Agent", cfg.GatewayUA)
	}

	start := time.Now()
	resp, err := upstream.NewClientForProxy(key.ProxyURL).Do(req)
	if err != nil {
		// Playground probes share production keys; never cool down live keys on
		// admin test cancellations, timeouts, or probe transport errors.
		elapsedMs := time.Since(start).Milliseconds()
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "latency_ms": elapsedMs})
		return
	}
	defer resp.Body.Close()

	const maxPlaygroundRespBytes = 2 << 20 // 2 MiB
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPlaygroundRespBytes+1))
	elapsedMs := time.Since(start).Milliseconds()
	if readErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to read upstream response: " + readErr.Error(), "latency_ms": elapsedMs})
		return
	}

	if resp.StatusCode >= 400 {
		// Do not mutate shared production key cooldowns from interactive Playground probes.
		errText := strings.TrimSpace(string(bodyBytes))
		if len(errText) > 2048 {
			errText = errText[:2048] + "...(truncated)"
		}
		if errText == "" {
			errText = fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode)
		}
		c.JSON(http.StatusOK, gin.H{
			"status":            resp.StatusCode,
			"latency_ms":        elapsedMs,
			"channel":           string(chosenChannel),
			"key_preview":       key.ValuePreview,
			"upstream_protocol": string(plan.TargetProtocol),
			"target_url":        plan.TargetURL,
			"error":             errText,
		})
		return
	}
	if int64(len(bodyBytes)) > maxPlaygroundRespBytes {
		c.JSON(http.StatusBadGateway, gin.H{"error": "upstream response exceeded 2 MiB limit", "latency_ms": elapsedMs})
		return
	}

	var rawDoc map[string]any
	if decErr := json.Unmarshal(bodyBytes, &rawDoc); decErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to parse upstream JSON: " + decErr.Error(), "latency_ms": elapsedMs})
		return
	}

	picker.MarkSuccess(key.ID)
	text, reasoning := extractPlaygroundText(plan.TargetProtocol, rawDoc)
	c.JSON(http.StatusOK, gin.H{
		"status":            resp.StatusCode,
		"latency_ms":        elapsedMs,
		"channel":           string(chosenChannel),
		"key_preview":       key.ValuePreview,
		"upstream_protocol": string(plan.TargetProtocol),
		"target_url":        plan.TargetURL,
		"text":              text,
		"reasoning":         reasoning,
		"usage":             rawDoc["usage"],
	})
}

func routeSupportsChannel(route config.ModelRoute, ch config.Upstream) bool {
	if len(route.Upstreams) > 0 {
		for _, u := range route.Upstreams {
			if u == ch {
				return true
			}
		}
		return false
	}
	if route.Upstream != "" {
		return route.Upstream == ch
	}
	return ch == config.UpstreamGo
}

func extractPlaygroundText(proto config.Protocol, doc map[string]any) (text, reasoning string) {
	if len(doc) == 0 {
		return "", ""
	}
	switch proto {
	case config.ProtocolMessages:
		if blocks, ok := doc["content"].([]any); ok {
			for _, b := range blocks {
				m, _ := b.(map[string]any)
				switch m["type"] {
				case "text":
					if s, ok := m["text"].(string); ok {
						text += s
					}
				case "thinking":
					if s, ok := m["thinking"].(string); ok {
						reasoning += s
					}
				}
			}
		}
	case config.ProtocolResponses:
		if outText, ok := doc["output_text"].(string); ok && outText != "" {
			text = outText
		}
		if outputs, ok := doc["output"].([]any); ok {
			for _, itemAny := range outputs {
				item, _ := itemAny.(map[string]any)
				if blocks, ok := item["content"].([]any); ok {
					for _, b := range blocks {
						m, _ := b.(map[string]any)
						typ, _ := m["type"].(string)
						if typ == "output_text" || typ == "text" {
							if s, ok := m["text"].(string); ok && text == "" {
								text += s
							}
						} else if strings.Contains(typ, "reasoning") {
							if s, ok := m["text"].(string); ok {
								reasoning += s
							}
						}
					}
				}
			}
		}
	case config.ProtocolGenerateContent:
		if cands, ok := doc["candidates"].([]any); ok && len(cands) > 0 {
			cand, _ := cands[0].(map[string]any)
			content, _ := cand["content"].(map[string]any)
			parts, _ := content["parts"].([]any)
			for _, pAny := range parts {
				pm, _ := pAny.(map[string]any)
				if s, ok := pm["text"].(string); ok {
					text += s
				}
			}
		}
	default:
		if choices, ok := doc["choices"].([]any); ok && len(choices) > 0 {
			c0, _ := choices[0].(map[string]any)
			msg, _ := c0["message"].(map[string]any)
			if s, ok := msg["content"].(string); ok {
				text = s
			}
			for _, rk := range []string{"reasoning_content", "reasoning", "reasoning_text"} {
				if s, ok := msg[rk].(string); ok && s != "" {
					reasoning = s
					break
				}
			}
		}
	}
	return strings.TrimSpace(text), strings.TrimSpace(reasoning)
}
