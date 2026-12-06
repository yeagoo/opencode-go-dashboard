package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/router"
	streampkg "github.com/yeagoo/opencode-go-dashboard/internal/stream"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/protocol"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

// proxyEmbeddings handles POST /v1/embeddings transparently with model resolution,
// channel/key failover, and gzip/zstd encoding support.
func proxyEmbeddings(p *pool.Picker) gin.HandlerFunc {
	return func(c *gin.Context) {
		body, ok := ReadClientRequestBody(c, maxRequestBodyBytes)
		if !ok {
			return
		}
		head := parseRequestBody(c.Request.URL.Path, body)
		proxyPassthroughRequest(c, p, config.ProtocolEmbeddings, strings.TrimSpace(head.Model), "", false, head.Body, head.HasModel)
	}
}

// proxyDecisions handles POST /v1/decisions and POST /systemone/v1/systemone transparently.
func proxyDecisions(p *pool.Picker) gin.HandlerFunc {
	return func(c *gin.Context) {
		body, ok := ReadClientRequestBody(c, maxRequestBodyBytes)
		if !ok {
			return
		}
		var opt struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(body, &opt)
		trimmedModel := strings.TrimSpace(opt.Model)
		proxyPassthroughRequest(c, p, config.ProtocolSystemOne, trimmedModel, "", opt.Stream, body, trimmedModel != "")
	}
}

// proxyGemini handles POST /v1beta/models/*action and POST /google/v1beta/models/*action
// for Google Gemini :generateContent and :streamGenerateContent transparently.
func proxyGemini(p *pool.Picker) gin.HandlerFunc {
	return func(c *gin.Context) {
		model, action, isStream, ok := parseGeminiActionPath(c)
		if !ok {
			releaseReservedRequest(c)
			writeOpenAIError(c, http.StatusBadRequest, "invalid_request_error",
				"invalid Gemini model action path; expected /models/{model}:generateContent or :streamGenerateContent")
			return
		}
		body, bodyOK := ReadClientRequestBody(c, maxRequestBodyBytes)
		if !bodyOK {
			return
		}
		proxyPassthroughRequest(c, p, config.ProtocolGenerateContent, model, action, isStream, body, false)
	}
}

func parseGeminiActionPath(c *gin.Context) (model string, action string, isStream bool, ok bool) {
	spec := strings.TrimSpace(strings.TrimPrefix(c.Param("action"), "/"))
	if spec == "" {
		return "", "", false, false
	}
	if !strings.Contains(spec, ":") {
		if decoded, err := url.PathUnescape(spec); err == nil {
			spec = decoded
		}
	}
	idx := strings.LastIndex(spec, ":")
	if idx <= 0 || idx+1 >= len(spec) {
		return "", "", false, false
	}
	modelPart := strings.TrimSpace(spec[:idx])
	actionPart := strings.TrimSpace(spec[idx+1:])
	if strings.Contains(modelPart, "%") {
		if decoded, err := url.PathUnescape(modelPart); err == nil {
			modelPart = decoded
		}
	}
	modelPart = strings.TrimPrefix(modelPart, "/")
	if after, found := strings.CutPrefix(modelPart, "models/"); found {
		modelPart = after
	} else if pos := strings.LastIndex(modelPart, "/models/"); pos >= 0 {
		modelPart = modelPart[pos+len("/models/"):]
	}
	modelPart = strings.TrimSpace(modelPart)
	if modelPart == "" {
		return "", "", false, false
	}
	switch actionPart {
	case "generateContent":
		return modelPart, actionPart, false, true
	case "streamGenerateContent":
		return modelPart, actionPart, true, true
	default:
		return "", "", false, false
	}
}

func resolvePassthroughRoute(inbound config.Protocol, model string) router.Resolution {
	res := router.Resolve(model, inbound)
	if !res.NotFound || inbound != config.ProtocolSystemOne || strings.TrimSpace(model) != "" {
		return res
	}
	for _, m := range config.AllEnabledModels() {
		if m.ModelType == "decision" || m.Protocol == config.ProtocolSystemOne {
			return router.Resolution{Route: m}
		}
	}
	return router.Resolve("systemone", config.ProtocolSystemOne)
}

func proxyPassthroughRequest(c *gin.Context, p *pool.Picker, inbound config.Protocol,
	model string, geminiAction string, stream bool, rawBody []byte, rewriteBodyModel bool) {

	start := time.Now()
	resolution := resolvePassthroughRoute(inbound, model)
	if resolution.NotFound {
		releaseReservedRequest(c)
		writeOpenAIError(c, http.StatusNotFound, "model_not_found", "model not found: "+model)
		return
	}
	route := resolution.Route
	if !resolution.IsPassthrough && !route.IsEnabled() {
		releaseReservedRequest(c)
		writeOpenAIError(c, http.StatusForbidden, "model_disabled",
			"model is disabled by administrator: "+route.ID)
		return
	}

	pol := extractRequestPolicyContext(c, inbound, rawBody)
	if !checkModelAccessPolicy(c, pol, route) {
		return
	}

	tracker := beginRequestTracking(c, route, inbound, start, stream)
	tracker.costMeta = extractCostRequestMeta(rawBody)
	defer tracker.flush()

	upstreamsToTry := route.Upstreams
	if len(upstreamsToTry) == 0 {
		upstreamsToTry = []config.Upstream{route.Upstream}
	}
	upstreamsToTry = uniqueUpstreams(upstreamsToTry)

	var lastResult attemptResult
	attemptedAny := false
	for ui, currentUpstream := range upstreamsToTry {
		if c.Writer.Written() {
			return
		}
		upstreamGroup := route.ResolveUpstreamGroup(currentUpstream)
		if allowed, permDenied, polErr := checkChannelPolicy(pol, ui, currentUpstream, upstreamGroup); !allowed {
			if permDenied {
				if ui+1 < len(upstreamsToTry) {
					continue
				}
				if !attemptedAny {
					releaseReservedRequest(c)
					writeOpenAIError(c, http.StatusForbidden, "permission_denied",
						"this token is not allowed to use group: "+upstreamGroup)
					return
				}
				break
			}
			attemptedAny = true
			if polErr != nil && lastResult.Response == nil && (lastResult.Err == nil || lastResult.Status == http.StatusServiceUnavailable) {
				lastResult = *polErr
			}
			if ui+1 < len(upstreamsToTry) {
				continue
			}
			break
		}
		attemptedAny = true
		routeCopy := route
		routeCopy.Group = upstreamGroup

		result := attemptPassthroughChannel(c, p, pol, routeCopy, inbound, geminiAction, stream, rawBody, rewriteBodyModel, start, currentUpstream, ui, upstreamsToTry)
		if result.Terminal || result.Handled || c.Writer.Written() {
			return
		}
		if lastResult.Response != nil && lastResult.Response != result.Response && lastResult.Response.Body != nil {
			_ = lastResult.Response.Body.Close()
		}
		lastResult = result
		if allowChannelFailover(c, pol, result, ui, len(upstreamsToTry)) {
			continue
		}
		break
	}

	writeFailoverResult(c, lastResult, attemptedAny)
}

func attemptPassthroughChannel(c *gin.Context, p *pool.Picker, pol *requestPolicyContext, route config.ModelRoute,
	inbound config.Protocol, geminiAction string, stream bool, rawBody []byte, rewriteBodyModel bool,
	start time.Time, currentUpstream config.Upstream, ui int, upstreamsToTry []config.Upstream) attemptResult {

	plan := router.PlanChannel(route, currentUpstream, inbound, geminiAction)
	if !plan.Supported {
		return attemptResult{
			Status:    http.StatusUnprocessableEntity,
			Err:       errors.New(plan.RejectReason),
			ErrorType: "unsupported_protocol",
			Retryable: ui+1 < len(upstreamsToTry),
		}
	}

	if ce := protocol.PreflightCheck(route, currentUpstream, inbound, plan.TargetProtocol, rawBody); ce != nil {
		return attemptResult{
			Status:    ce.HTTPStatus,
			Err:       ce,
			ErrorType: ce.Code,
			Retryable: ui+1 < len(upstreamsToTry),
		}
	}

	target := appendForwardQuery(plan.TargetURL, c.Request.URL.RawQuery)
	if _, err := upstream.ValidateUpstreamURL(target); err != nil {
		return attemptResult{
			Status:    http.StatusBadGateway,
			Err:       err,
			Retryable: ui+1 < len(upstreamsToTry),
		}
	}

	realModel := route.TargetRealModel(currentUpstream)
	upstreamBody := rawBody
	if rewriteBodyModel && realModel != "" {
		if rewritten, ok := router.RewriteRequestModel(upstreamBody, realModel); ok {
			upstreamBody = rewritten
		}
	}
	if realModel == "" {
		realModel = route.ID
	}

	attempts, pickErrRes := pickChannelAttempts(c, p, pol, route, route.Group)
	if pickErrRes != nil {
		pickErrRes.Retryable = pickErrRes.Retryable && ui+1 < len(upstreamsToTry)
		return *pickErrRes
	}

	rawSess := ""
	if pol != nil {
		rawSess = pol.rawSessionID
	}
	tracker := getAttemptTracker(c)
	for i := range attempts {
		key := &attempts[i]
		p.MarkUsed(key.ID)
		tracker.beginAttempt(plan.TargetProtocol, realModel)

		res := executePassthroughKeyAttempt(c, p, key, route, currentUpstream, inbound, stream, start, target, upstreamBody, rawSess, i, attempts, ui, upstreamsToTry)
		if res.Terminal || res.Handled || c.Writer.Written() {
			return res
		}
		if res.Retryable && i+1 < len(attempts) {
			if res.Response != nil && res.Response.Body != nil {
				_ = res.Response.Body.Close()
			}
			continue
		}
		return res
	}

	return attemptResult{
		Status:    http.StatusBadGateway,
		Retryable: ui+1 < len(upstreamsToTry),
	}
}

func executePassthroughKeyAttempt(c *gin.Context, p *pool.Picker, key *store.Key,
	route config.ModelRoute, currentUpstream config.Upstream, inbound config.Protocol, stream bool, start time.Time,
	target string, upstreamBody []byte, rawSess string, keyIdx int, attempts []store.Key,
	ui int, upstreamsToTry []config.Upstream) attemptResult {

	ctx, cancel := upstreamRequestContext(c.Request.Context(), stream)
	ctx, writeTracker := withOutboundWriteTrace(ctx)
	req, err := http.NewRequestWithContext(ctx, c.Request.Method, target, bytes.NewReader(upstreamBody))
	if err != nil {
		cancel()
		markAndLog(c, p, key, route, inbound, http.StatusInternalServerError, start, stream, nil, err.Error())
		return attemptResult{
			Status:    http.StatusInternalServerError,
			Err:       err,
			Retryable: false,
		}
	}
	applyGatewayOutboundHeaders(req.Header, c.Request.Header, config.Get(), currentUpstream, inbound, rawSess)
	setContentLength(req, len(upstreamBody))
	injectUpstreamAuth(req.Header, key.Value)
	if inbound == config.ProtocolGenerateContent {
		req.Header.Set("x-goog-api-key", key.Value)
	}

	markUpstreamDispatched(c)
	resp, err := upstream.NewClientForProxy(key.ProxyURL).Do(req)
	if err != nil {
		cancel()
		cls := classifyUpstreamDoError(c.Request.Context(), err, writeTracker.WroteAny())
		if cls.MarkKeyFail {
			markKeyFailure(p, key, cls.Status, nil)
		}
		markAndLogWithOutcome(c, p, key, route, inbound, cls.Status, cls.OutcomeStatus, cls.ErrorType, start, stream, nil, cls.Message)
		if cls.Terminal && cls.Status == statusClientClosedRequest {
			return attemptResult{Terminal: true}
		}
		if cls.OutcomeUnknown {
			// Post-send timeout / outcome_unknown MUST NEVER be replayed across keys or channels.
			return attemptResult{
				Status:    cls.Status,
				Err:       err,
				ErrorType: cls.ErrorType,
				Retryable: false,
			}
		}
		return attemptResult{
			Status:    cls.Status,
			Err:       err,
			ErrorType: cls.ErrorType,
			Retryable: keyIdx+1 < len(attempts) || ui+1 < len(upstreamsToTry),
		}
	}

	if shouldRetryWithNextKey(resp.StatusCode) && keyIdx+1 < len(attempts) {
		body, readErr := readUpstreamErrorBody(resp, maxErrorBodyRead)
		cancel()
		if readErr != nil {
			markKeyFailure(p, key, resp.StatusCode, nil)
			markAndLog(c, p, key, route, inbound, http.StatusBadGateway, start, stream, nil, readErr.Error())
		} else {
			markKeyFailure(p, key, resp.StatusCode, body)
			markAndLog(c, p, key, route, inbound, resp.StatusCode, start, stream, nil, summarizeUpstreamError(resp.StatusCode, body))
		}
		return attemptResult{Retryable: true}
	}

	if shouldMarkUpstreamFailure(resp.StatusCode) {
		body, readErr := readUpstreamErrorBody(resp, maxErrorBodyRead)
		cancel()
		if readErr != nil {
			markKeyFailure(p, key, resp.StatusCode, nil)
			markAndLog(c, p, key, route, inbound, http.StatusBadGateway, start, stream, nil, readErr.Error())
		} else {
			markKeyFailure(p, key, resp.StatusCode, body)
			markAndLog(c, p, key, route, inbound, resp.StatusCode, start, stream, nil, summarizeUpstreamError(resp.StatusCode, body))
		}
		return attemptResult{
			Response:  resp,
			Status:    resp.StatusCode,
			Retryable: ui+1 < len(upstreamsToTry),
		}
	}

	if resp.StatusCode >= 400 {
		body, readErr := readUpstreamErrorBody(resp, maxErrorBodyRead)
		cancel()
		if readErr != nil {
			markAndLog(c, p, key, route, inbound, resp.StatusCode, start, stream, nil, readErr.Error())
		} else {
			markAndLog(c, p, key, route, inbound, resp.StatusCode, start, stream, nil, summarizeUpstreamError(resp.StatusCode, body))
		}
		return attemptResult{
			Response:  resp,
			Status:    resp.StatusCode,
			Err:       fmt.Errorf("upstream returned %d", resp.StatusCode),
			Retryable: resp.StatusCode == http.StatusRequestTimeout && ui+1 < len(upstreamsToTry),
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isSSE := strings.Contains(ct, "text/event-stream") || (stream && strings.EqualFold(c.Query("alt"), "sse") && ct == "")

	var rr responseResult
	if isSSE {
		rr = writePassthroughSSE(c, resp, p, key, route, inbound, start)
	} else {
		rr = writePassthroughNonSSE(c, resp, stream, p, key, route, inbound, start)
	}
	cancel()

	if rr.Terminal {
		return attemptResult{Terminal: true}
	}
	if rr.ResponseStarted || c.Writer.Written() {
		return attemptResult{Handled: true}
	}
	return attemptResult{
		Status:    http.StatusBadGateway,
		Err:       rr.Err,
		Retryable: rr.Retryable && (keyIdx+1 < len(attempts) || ui+1 < len(upstreamsToTry)),
	}
}

func writePassthroughNonSSE(c *gin.Context, resp *http.Response, stream bool,
	p *pool.Picker, key *store.Key, route config.ModelRoute, inbound config.Protocol, start time.Time) responseResult {

	body, err := ReadUpstreamBody(resp, maxNonStreamBodyRead)
	if err != nil {
		if isClientContextError(err) {
			markAndLog(c, p, key, route, inbound, statusClientClosedRequest, start, stream, nil,
				"client canceled request: "+err.Error())
			return responseResult{Terminal: true}
		}
		markKeyFailure(p, key, http.StatusBadGateway, nil)
		markAndLog(c, p, key, route, inbound, http.StatusBadGateway, start, stream, nil, err.Error())
		return responseResult{Err: err, Retryable: true}
	}

	copyResponseHeaders(c, resp)
	c.Writer.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	c.Writer.WriteHeader(resp.StatusCode)
	if len(body) > 0 {
		_, _ = c.Writer.Write(body)
	}

	usage := extractPassthroughUsage(inbound, body)
	p.MarkSuccess(key.ID)
	bindSuccessfulSession(c, p, key, inbound, body)
	markAndLog(c, p, key, route, inbound, resp.StatusCode, start, stream, usage, "")
	return responseResult{ResponseStarted: true}
}

type passthroughSSEWriter struct {
	c         *gin.Context
	resp      *http.Response
	committed bool
}

func (w *passthroughSSEWriter) Write(p []byte) (int, error) {
	if !w.committed {
		copyResponseHeaders(w.c, w.resp)
		w.c.Writer.WriteHeader(w.resp.StatusCode)
		w.committed = true
	}
	return w.c.Writer.Write(p)
}

func (w *passthroughSSEWriter) Flush() {
	if w.committed {
		if flusher, ok := w.c.Writer.(http.Flusher); ok {
			flusher.Flush()
		}
	}
}

func writePassthroughSSE(c *gin.Context, resp *http.Response,
	p *pool.Picker, key *store.Key, route config.ModelRoute, inbound config.Protocol, start time.Time) responseResult {

	rc, decompressed, wrapErr := WrapUpstreamBody(resp)
	if wrapErr != nil {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		markKeyFailure(p, key, http.StatusBadGateway, nil)
		markAndLog(c, p, key, route, inbound, http.StatusBadGateway, start, true, nil, wrapErr.Error())
		return responseResult{Err: wrapErr, Retryable: true}
	}
	if decompressed {
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
	}
	defer rc.Close()

	var capturedUsage *usageAccounting
	writer := &passthroughSSEWriter{c: c, resp: resp}
	pipeRes := streampkg.Pipe(writer, rc, start, func(rawLine []byte) error {
		trimmed := bytes.TrimSpace(rawLine)
		if !bytes.HasPrefix(trimmed, []byte("data:")) {
			return nil
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			return nil
		}
		if u := extractPassthroughUsage(inbound, payload); u != nil {
			capturedUsage = mergeUsageAccounting(capturedUsage, u)
		}
		return nil
	})

	if pipeRes.Err != nil {
		if isClientContextError(pipeRes.Err) {
			status := statusClientClosedRequest
			if writer.committed {
				status = resp.StatusCode
			}
			markAndLog(c, p, key, route, inbound, status, start, true, capturedUsage,
				"client canceled request: "+pipeRes.Err.Error(), pipeRes.FirstByteMs)
			return responseResult{ResponseStarted: writer.committed, Terminal: true}
		}
		markKeyFailure(p, key, http.StatusBadGateway, nil)
		if !writer.committed {
			markAndLog(c, p, key, route, inbound, http.StatusBadGateway, start, true, capturedUsage, pipeRes.Err.Error(), pipeRes.FirstByteMs)
			return responseResult{Err: pipeRes.Err, Retryable: true}
		}
		markAndLog(c, p, key, route, inbound, resp.StatusCode, start, true, capturedUsage, pipeRes.Err.Error(), pipeRes.FirstByteMs)
		return responseResult{ResponseStarted: true}
	}

	if !writer.committed {
		copyResponseHeaders(c, resp)
		c.Writer.WriteHeader(resp.StatusCode)
		writer.committed = true
	}

	p.MarkSuccess(key.ID)
	bindSuccessfulSession(c, p, key, inbound, nil)
	markAndLog(c, p, key, route, inbound, resp.StatusCode, start, true, capturedUsage, "", pipeRes.FirstByteMs)
	return responseResult{ResponseStarted: true}
}

func appendForwardQuery(baseTarget, rawQuery string) string {
	trimmed := strings.TrimSpace(rawQuery)
	if trimmed == "" {
		return baseTarget
	}
	vals, err := url.ParseQuery(trimmed)
	if err != nil {
		return baseTarget
	}
	vals.Del("key")
	vals.Del("api_key")
	encoded := vals.Encode()
	if encoded == "" {
		return baseTarget
	}
	if strings.Contains(baseTarget, "?") {
		return baseTarget + "&" + encoded
	}
	return baseTarget + "?" + encoded
}

// readUpstreamErrorBody reads a small upstream error body and decompresses gzip/zstd
// when validly encoded, falling back to raw bytes if the upstream set a bogus header.
func readUpstreamErrorBody(resp *http.Response, limit int64) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	enc := normalizeEncoding(resp.Header.Get("Content-Encoding"))
	if enc != "" && enc != "identity" {
		if decoded, _, decErr := DecodeCompressedBytes(enc, raw); decErr == nil {
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
			return decoded, nil
		}
	}
	return raw, nil
}

// writeFailoverResult writes the unified final response when no channel handled the request.
func writeFailoverResult(c *gin.Context, lastResult attemptResult, attemptedAny bool) {
	if lastResult.Response != nil {
		copyControlHeaders(c, lastResult.Response)
		if lastResult.Response.Body != nil {
			_ = lastResult.Response.Body.Close()
		}
		writeOpenAIError(c, lastResult.Status, upstreamErrorType(lastResult.Status), genericUpstreamMessage(lastResult.Status))
		return
	}
	if lastResult.Err != nil {
		errType := lastResult.ErrorType
		if errType == "" {
			errType = "upstream_error"
		}
		msg := genericUpstreamMessage(lastResult.Status)
		switch errType {
		case "unsupported_protocol", "conversion_error", "unsupported_capability", "session_state_locked":
			msg = lastResult.Err.Error()
		}
		if t := getAttemptTracker(c); t != nil {
			t.recordFailureIfUnset(lastResult.Status, errType, lastResult.Err.Error())
		}
		writeOpenAIError(c, lastResult.Status, errType, msg)
		return
	}
	if !attemptedAny {
		writeOpenAIError(c, http.StatusForbidden, "permission_denied",
			"this token is not allowed to use any upstream group")
		return
	}
	if t := getAttemptTracker(c); t != nil {
		t.recordFailureIfUnset(http.StatusBadGateway, "upstream_error", "all upstream channels failed")
	}
	writeOpenAIError(c, http.StatusBadGateway, "upstream_error", genericUpstreamMessage(http.StatusBadGateway))
}

func extractPassthroughUsage(inbound config.Protocol, body []byte) *usageAccounting {
	if u := usageFromResponse(inbound, body); u != nil {
		return u
	}
	if inbound != config.ProtocolGenerateContent || len(body) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	meta := objectField(doc, "usageMetadata")
	if len(meta) == 0 {
		return nil
	}
	acc := &usageAccounting{
		InputTokens:     numberField(meta, "promptTokenCount"),
		OutputTokens:    numberField(meta, "candidatesTokenCount"),
		CacheReadTokens: numberField(meta, "cachedContentTokenCount"),
		ReasoningTokens: numberField(meta, "thoughtsTokenCount"),
		TotalTokens:     numberField(meta, "totalTokenCount"),
	}
	acc.recomputeTotalIfNeeded()
	return acc
}
