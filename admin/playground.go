package admin

import (
	"bytes"
	"context"
	"encoding/json"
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
	if chosenChannel == "" {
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
	req.Header.Set("Authorization", "Bearer "+key.Value)
	if plan.TargetProtocol == config.ProtocolGenerateContent {
		req.Header.Set("x-goog-api-key", key.Value)
		req.Header.Set("x-opencode-session", "admin-playground")
	}
	if cfg := config.Get(); cfg != nil && cfg.GatewayUA != "" {
		req.Header.Set("User-Agent", cfg.GatewayUA)
	}

	start := time.Now()
	resp, err := upstream.NewClientForProxy(key.ProxyURL).Do(req)
	elapsedMs := time.Since(start).Milliseconds()
	if err != nil {
		picker.MarkFailure(key.ID)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "latency_ms": elapsedMs})
		return
	}
	defer resp.Body.Close()

	var rawDoc map[string]any
	decErr := json.NewDecoder(resp.Body).Decode(&rawDoc)
	if resp.StatusCode >= 400 {
		picker.MarkFailureWithQuota(key.ID, resp.StatusCode, nil, "")
		errPreview, _ := json.Marshal(rawDoc)
		c.JSON(http.StatusOK, gin.H{
			"status":            resp.StatusCode,
			"latency_ms":        elapsedMs,
			"channel":           string(chosenChannel),
			"key_preview":       key.ValuePreview,
			"upstream_protocol": string(plan.TargetProtocol),
			"target_url":        plan.TargetURL,
			"error":             string(errPreview),
		})
		return
	}
	if decErr != nil {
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
