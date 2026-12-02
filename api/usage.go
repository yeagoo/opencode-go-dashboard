package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	streampkg "github.com/yeagoo/opencode-go-dashboard/internal/stream"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/protocol"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

type requestExecutionTracker struct {
	c                   *gin.Context
	requestID           string
	tok                 *store.Token
	route               config.ModelRoute
	inbound             config.Protocol
	upstreamProto       config.Protocol
	upstreamModel       string
	sessionIDHash       string
	costMeta            costRequestMeta
	start               time.Time
	attemptStart        time.Time
	stream              bool
	attempts            []store.RequestAttempt
	finalKey            *store.Key
	finalStatus         int
	finalOutcome        string
	finalErrorType      string
	finalErrorDetail    string
	finalUsage          *usageAccounting
	finalFirstResponseMs int64
	finalTTFTMs         int64
	flushed             bool
}

func extractCostRequestMeta(rawBody []byte) costRequestMeta {
	if len(rawBody) == 0 {
		return costRequestMeta{}
	}
	var probe struct {
		ServiceTier string `json:"service_tier"`
		Batch       bool   `json:"batch"`
	}
	_ = json.Unmarshal(rawBody, &probe)
	return costRequestMeta{
		ServiceTier: strings.TrimSpace(probe.ServiceTier),
		Batch:       probe.Batch,
	}
}

func beginRequestTracking(c *gin.Context, route config.ModelRoute, inbound config.Protocol, start time.Time, stream bool) *requestExecutionTracker {
	var tok *store.Token
	if tokAny, exists := c.Get("token"); exists {
		tok, _ = tokAny.(*store.Token)
	}
	t := &requestExecutionTracker{
		c:             c,
		requestID:     usageRequestID(c, nil, start),
		tok:           tok,
		route:         route,
		inbound:       inbound,
		upstreamProto: route.Protocol,
		upstreamModel: route.RealModel,
		start:         start,
		attemptStart:  start,
		stream:        stream,
	}
	c.Set(ctxAttemptTrackerKey, t)
	return t
}

func getAttemptTracker(c *gin.Context) *requestExecutionTracker {
	if c == nil {
		return nil
	}
	if v, ok := c.Get(ctxAttemptTrackerKey); ok {
		t, _ := v.(*requestExecutionTracker)
		return t
	}
	return nil
}

func (t *requestExecutionTracker) beginAttempt(uProto config.Protocol, uModel string) {
	if t == nil {
		return
	}
	t.attemptStart = time.Now()
	if uProto != "" {
		t.upstreamProto = uProto
	}
	if uModel != "" {
		t.upstreamModel = uModel
	}
}

func (t *requestExecutionTracker) recordFailureIfUnset(status int, errType, errDetail string) {
	if t == nil {
		return
	}
	if len(t.attempts) > 0 || t.finalStatus != 0 {
		return
	}
	t.finalStatus = status
	t.finalOutcome = store.OutcomeError
	t.finalErrorType = errType
	t.finalErrorDetail = errDetail
}

func (t *requestExecutionTracker) recordAttempt(key *store.Key, route config.ModelRoute, status int, outcome, errType, errDetail string, usage *usageAccounting, firstResponseMs ...int64) {
	now := time.Now()
	attStart := t.attemptStart
	if attStart.IsZero() {
		attStart = t.start
	}
	var keyID uint
	channel := route.Group
	if key != nil {
		keyID = key.ID
		if key.Channel != "" {
			channel = key.Channel
		}
	}
	t.attempts = append(t.attempts, store.RequestAttempt{
		RequestID:        t.requestID,
		AttemptNo:        len(t.attempts) + 1,
		Channel:          channel,
		KeyID:            keyID,
		UpstreamProtocol: string(t.upstreamProto),
		StatusCode:       status,
		OutcomeStatus:    outcome,
		DurationMs:       now.Sub(attStart).Milliseconds(),
		ErrorType:        errType,
		ErrorDetail:      errDetail,
		CreatedAt:        now.UTC(),
	})

	t.route = route
	t.finalKey = key
	t.finalStatus = status
	t.finalOutcome = outcome
	t.finalErrorType = errType
	t.finalErrorDetail = errDetail
	t.finalUsage = usage
	if len(firstResponseMs) > 0 && firstResponseMs[0] > 0 {
		t.finalFirstResponseMs = firstResponseMs[0]
	}
	if len(firstResponseMs) > 1 && firstResponseMs[1] > 0 {
		t.finalTTFTMs = firstResponseMs[1]
	}
}

func (t *requestExecutionTracker) flush() {
	if t == nil || t.flushed {
		return
	}
	t.flushed = true
	if len(t.attempts) == 0 && t.finalStatus < 400 {
		return
	}
	persistConsolidatedUsage(
		t.c,
		t.requestID,
		t.tok,
		t.finalKey,
		t.route,
		t.inbound,
		t.upstreamProto,
		t.upstreamModel,
		t.sessionIDHash,
		t.costMeta,
		t.finalStatus,
		t.finalOutcome,
		t.finalErrorType,
		t.finalErrorDetail,
		t.start,
		t.stream,
		t.finalUsage,
		len(t.attempts),
		t.attempts,
		t.finalFirstResponseMs,
		t.finalTTFTMs,
	)
}

// markAndLog records an upstream attempt (into the active requestExecutionTracker
// when present) or falls back to writing a single usage row asynchronously.
func markAndLog(c *gin.Context, p *pool.Picker, key *store.Key, route config.ModelRoute,
	proto config.Protocol, status int, start time.Time, stream bool, usage *usageAccounting, errMsg string, firstResponseMs ...int64) {

	outcome := store.OutcomeSuccess
	if status >= 400 {
		outcome = store.OutcomeError
	} else if status == 0 {
		outcome = store.OutcomeUnknown
	}
	markAndLogWithOutcome(c, p, key, route, proto, status, outcome, "", start, stream, usage, errMsg, firstResponseMs...)
}

func markAndLogWithOutcome(c *gin.Context, _ *pool.Picker, key *store.Key, route config.ModelRoute,
	proto config.Protocol, status int, outcome string, errType string, start time.Time, stream bool, usage *usageAccounting, errMsg string, firstResponseMs ...int64) {

	if outcome == "" {
		if status == 0 {
			outcome = store.OutcomeUnknown
		} else if status >= 400 {
			outcome = store.OutcomeError
		} else {
			outcome = store.OutcomeSuccess
		}
	}
	if t := getAttemptTracker(c); t != nil {
		t.recordAttempt(key, route, status, outcome, errType, errMsg, usage, firstResponseMs...)
		return
	}

	var tok *store.Token
	if tokAny, exists := c.Get("token"); exists {
		tok, _ = tokAny.(*store.Token)
	}
	frt := int64(0)
	ttft := int64(0)
	if len(firstResponseMs) > 0 && firstResponseMs[0] > 0 {
		frt = firstResponseMs[0]
	}
	if len(firstResponseMs) > 1 && firstResponseMs[1] > 0 {
		ttft = firstResponseMs[1]
	}
	reqID := usageRequestID(c, key, start)
	persistConsolidatedUsage(
		c, reqID, tok, key, route, proto, route.Protocol, route.RealModel, "", costRequestMeta{},
		status, outcome, errType, errMsg, start, stream, usage, 1, nil, frt, ttft,
	)
}

func persistConsolidatedUsage(
	c *gin.Context,
	reqID string,
	tok *store.Token,
	key *store.Key,
	route config.ModelRoute,
	inbound config.Protocol,
	upstreamProto config.Protocol,
	upstreamModel string,
	sessionIDHash string,
	costMeta costRequestMeta,
	status int,
	outcome string,
	errType string,
	errMsg string,
	start time.Time,
	stream bool,
	usage *usageAccounting,
	attemptCount int,
	attempts []store.RequestAttempt,
	frt int64,
	ttft int64,
) {
	var tokenID uint
	var tokenName string
	if tok != nil {
		tokenID = tok.ID
		tokenName = tok.Name
	}
	if usage == nil {
		usage = &usageAccounting{}
	}
	now := time.Now().UTC()
	groupMultiplier := config.GroupMultiplier(route.Group)
	bill := computeBilling(route, usage, costMeta, groupMultiplier, now)
	timing := finalizeResponseTiming(responseTiming{FirstResponseMs: frt, TTFTMs: ttft}, stream, status, time.Since(start))

	var keyID uint
	channel := route.Group
	if key != nil {
		keyID = key.ID
		if key.Channel != "" {
			channel = key.Channel
		}
	}
	if upstreamProto == "" {
		upstreamProto = route.Protocol
	}
	if upstreamModel == "" {
		upstreamModel = route.RealModel
	}
	write5m := usage.CacheWrite5mTokens
	if write5m == 0 && usage.CacheWrite1hTokens == 0 {
		write5m = usage.CacheCreationTokens
	}
	listNano := bill.ListCostNano
	actualNano := bill.ActualCostNano
	allowNano := bill.AllowanceCostNano
	entry := store.UsageLog{
		RequestID:          reqID,
		TokenID:            tokenID,
		TokenName:          tokenName,
		FinalChannel:       channel,
		KeyGroup:           route.Group,
		FinalKeyID:         keyID,
		SessionIDHash:      sessionIDHash,
		Model:              route.ID,
		UpstreamModel:      upstreamModel,
		InboundProtocol:    string(inbound),
		UpstreamProtocol:   string(upstreamProto),
		IPAddress:          c.ClientIP(),
		StatusCode:         status,
		OutcomeStatus:      outcome,
		AttemptCount:       attemptCount,
		DurationMs:         time.Since(start).Milliseconds(),
		FirstResponseMs:    timing.FirstResponseMs,
		TTFTMs:             timing.TTFTMs,
		Stream:             stream,
		InputTokens:        usage.InputTokens,
		OutputTokens:       usage.OutputTokens,
		ReasoningTokens:    usage.ReasoningTokens,
		CacheReadTokens:    usage.CacheReadTokens,
		CacheWrite5mTokens: write5m,
		CacheWrite1hTokens: usage.CacheWrite1hTokens,
		TotalTokens:        usage.TotalTokens,
		BillingMode:        bill.BillingMode,
		BillingSource:      bill.BillingSource,
		ListCostNano:       &listNano,
		ActualCostNano:     &actualNano,
		AllowanceCostNano:  &allowNano,
		GroupMultiplierBP:  bill.GroupMultiplierBP,
		PriceSnapshotJSON:  bill.PriceSnapshotJSON,
		ErrorType:          errType,
		ErrorDetail:        errMsg,
		CreatedAt:          now,
	}
	store.RecordUsageAsync(entry, attempts)
}

// finalizeResponseTiming keeps successful streamed rows useful when an
// upstream or conversion path completes without exposing a separately
// observable first byte. The request duration is the only reliable boundary
// left in that case, and it also gives the UI enough data to calculate TPS.
func finalizeResponseTiming(timing responseTiming, stream bool, status int, elapsed time.Duration) responseTiming {
	if stream && status < 400 && timing.FirstResponseMs <= 0 {
		timing.FirstResponseMs = maxInt64(1, elapsed.Milliseconds())
	}
	return timing
}

// responseTiming contains the two stream milestones shown in the usage UI.
// FRT is the time to the first upstream SSE event; TTFT is the time to the
// first actual generated token/content delta. Both are zero when the stream
// did not reach the corresponding milestone.
type responseTiming struct {
	FirstResponseMs int64
	TTFTMs          int64
}

func (m responseTiming) args() []int64 {
	return []int64{m.FirstResponseMs, m.TTFTMs}
}

// streamTimingCapture observes SSE bytes without changing the bytes written
// to the client. It is deliberately protocol-aware only for identifying the
// first generated token; usage extraction remains in the existing parsers.
type streamTimingCapture struct {
	proto   config.Protocol
	start   time.Time
	pending []byte
	timing  responseTiming
}

func newStreamTimingCapture(proto config.Protocol, start time.Time) *streamTimingCapture {
	return &streamTimingCapture{proto: proto, start: start}
}

func (c *streamTimingCapture) Write(p []byte) (int, error) {
	c.pending = append(c.pending, p...)
	for {
		i := bytes.IndexByte(c.pending, '\n')
		if i < 0 {
			break
		}
		line := append([]byte(nil), c.pending[:i+1]...)
		c.pending = c.pending[i+1:]
		c.observeLine(line)
	}
	return len(p), nil
}

func (c *streamTimingCapture) Observe(p []byte) {
	_, _ = c.Write(p)
}

func (c *streamTimingCapture) observeLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return
	}
	if c.timing.FirstResponseMs == 0 {
		c.timing.FirstResponseMs = maxInt64(1, time.Since(c.start).Milliseconds())
	}
	if c.timing.TTFTMs == 0 && sseLineHasGeneratedToken(c.proto, payload) {
		c.timing.TTFTMs = maxInt64(1, time.Since(c.start).Milliseconds())
	}
}

func (c *streamTimingCapture) Metrics() responseTiming {
	// The final SSE line is allowed to omit its trailing newline. Flush the
	// pending fragment before persisting metrics so a last data event cannot
	// make FRT/TTFT appear empty.
	if len(c.pending) > 0 {
		pending := c.pending
		c.pending = nil
		c.observeLine(pending)
	}
	return c.timing
}

func (c *streamTimingCapture) SetFirstResponseNow() {
	if c.timing.FirstResponseMs == 0 {
		c.timing.FirstResponseMs = maxInt64(1, time.Since(c.start).Milliseconds())
	}
}

// firstByteTimingReader records the time at which the upstream first returns
// response bytes. This is the stable FRT boundary even when the first read
// contains Responses lifecycle events that are intentionally buffered before
// the first content event is forwarded.
type firstByteTimingReader struct {
	src     io.Reader
	capture *streamTimingCapture
}

func (r *firstByteTimingReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		r.capture.SetFirstResponseNow()
	}
	return n, err
}

type timingWriter struct {
	dst     io.Writer
	capture *streamTimingCapture
}

func (w *timingWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.capture.Observe(p[:n])
	}
	return n, err
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func sseLineHasGeneratedToken(proto config.Protocol, payload []byte) bool {
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return false
	}
	nonEmpty := func(v any) bool {
		s, ok := v.(string)
		return ok && strings.TrimSpace(s) != ""
	}
	nonEmptyContent := func(v any) bool {
		if nonEmpty(v) {
			return true
		}
		items, ok := v.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			m, _ := item.(map[string]any)
			if nonEmpty(m["text"]) || nonEmpty(m["value"]) || nonEmpty(m["content"]) {
				return true
			}
		}
		return false
	}
	if proto == config.ProtocolChat {
		choices, _ := raw["choices"].([]any)
		for _, item := range choices {
			choice, _ := item.(map[string]any)
			delta, _ := choice["delta"].(map[string]any)
			if nonEmptyContent(delta["content"]) || nonEmptyContent(delta["reasoning_content"]) || nonEmptyContent(delta["text"]) {
				return true
			}
			if calls, ok := delta["tool_calls"].([]any); ok {
				for _, call := range calls {
					m, _ := call.(map[string]any)
					fn, _ := m["function"].(map[string]any)
					if nonEmpty(m["arguments"]) || nonEmpty(fn["arguments"]) || nonEmpty(fn["name"]) {
						return true
					}
				}
			}
		}
		return false
	}
	if proto == config.ProtocolMessages {
		if raw["type"] == "content_block_delta" {
			delta, _ := raw["delta"].(map[string]any)
			return nonEmptyContent(delta["text"]) || nonEmptyContent(delta["partial_json"]) || nonEmptyContent(delta["thinking"])
		}
		return false
	}
	if proto == config.ProtocolResponses {
		typ, _ := raw["type"].(string)
		return strings.HasSuffix(typ, ".delta") && (strings.Contains(typ, "text") || strings.Contains(typ, "arguments") || strings.Contains(typ, "reasoning")) && nonEmptyContent(raw["delta"])
	}
	return false
}

// incrementRequestsUsed is kept as a lifecycle hook point.
// Capped tokens (MaxRequests > 0) already atomically reserved 1 slot inside
// RequestLimitMiddleware at entry; unlimited tokens (MaxRequests <= 0)
// intentionally skip DB counter writes to avoid write contention.
func incrementRequestsUsed(c *gin.Context) {}

func markUpstreamDispatched(c *gin.Context) {
	if c == nil {
		return
	}
	c.Set(ctxUpstreamDispatchedKey, true)
}

func releaseReservedRequest(c *gin.Context) {
	if c == nil {
		return
	}
	if reservedAny, ok := c.Get(ctxRequestReservedKey); ok {
		if reserved, _ := reservedAny.(bool); !reserved {
			return
		}
		if c.GetBool(ctxUpstreamDispatchedKey) {
			return
		}
		c.Set(ctxRequestReservedKey, false)
	} else if c.GetBool(ctxUpstreamDispatchedKey) {
		return
	}
	if tokAny, exists := c.Get("token"); exists {
		if tok, ok := tokAny.(*store.Token); ok && tok.MaxRequests > 0 {
			store.ReleaseRequest(tok.ID)
		}
	}
}

var usageRequestSeq atomic.Uint64

func usageRequestID(c *gin.Context, key *store.Key, start time.Time) string {
	seq := usageRequestSeq.Add(1)
	for _, header := range []string{"X-Request-Id", "X-Request-ID", "Request-Id", "Request-ID"} {
		if v := strings.TrimSpace(c.Writer.Header().Get(header)); v != "" {
			return fmt.Sprintf("%s#%d", v, seq)
		}
		if v := strings.TrimSpace(c.GetHeader(header)); v != "" {
			return fmt.Sprintf("%s#%d", v, seq)
		}
	}
	keyID := uint(0)
	if key != nil {
		keyID = key.ID
	}
	return fmt.Sprintf("req_%d_%d_%d", start.UnixNano(), keyID, seq)
}

type usageAccounting struct {
	InputTokens          int
	OutputTokens         int
	ReasoningTokens      int
	CacheTokens          int
	CacheReadTokens      int
	CacheCreationTokens  int
	CacheWrite5mTokens   int
	CacheWrite1hTokens   int
	TotalTokens          int
	CacheIncludedInInput bool
	CacheCreationInInput bool
	TotalExplicit        bool
	UpstreamCostUSD      *float64
	UpstreamCostSource   string
}

func usageFromResponse(proto config.Protocol, body []byte) *usageAccounting {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}
	u, _ := raw["usage"].(map[string]any)
	return usageFromRawMap(u, proto)
}

func usageFromIRUsage(resp *protocol.IRResponse) *usageAccounting {
	if resp == nil || resp.Usage == nil {
		return nil
	}
	u := resp.Usage
	acct := &usageAccounting{
		InputTokens:         u.PromptTokens,
		OutputTokens:        u.CompletionTokens,
		TotalTokens:         u.TotalTokens,
		TotalExplicit:       u.TotalTokens > 0,
		CacheReadTokens:     u.CacheReadTokens,
		CacheCreationTokens: u.CacheCreationTokens,
		ReasoningTokens:     u.ReasoningTokens,
	}
	if acct.CacheReadTokens > 0 {
		acct.CacheTokens = acct.CacheReadTokens
	}
	acct.recomputeTotalIfNeeded()
	if acct.InputTokens == 0 && acct.OutputTokens == 0 && acct.TotalTokens == 0 {
		return nil
	}
	return acct
}

func proxyStreamAndCaptureUsage(dst io.Writer, src io.Reader, proto config.Protocol, start time.Time) (*usageAccounting, int64, error) {
	var usage *usageAccounting
	pipeResult := streampkg.Pipe(dst, src, start, func(rawLine []byte) error {
		// Snapshot the line since scanner.Bytes() is reused on next Scan.
		line := append([]byte(nil), rawLine...)
		if nextUsage := usageFromSSELine(proto, line); nextUsage != nil {
			usage = mergeUsageAccounting(usage, nextUsage)
		}
		return nil
	})
	return usage, pipeResult.FirstByteMs, pipeResult.Err
}

func isSSEDataLine(line []byte) bool {
	if !bytes.HasPrefix(line, []byte("data: ")) {
		return false
	}
	payload := bytes.TrimSpace(line[6:])
	return len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]"))
}

func mergeUsageAccounting(base, next *usageAccounting) *usageAccounting {
	if base == nil {
		return next
	}
	if next == nil {
		return base
	}
	if next.InputTokens > 0 {
		base.InputTokens = next.InputTokens
	}
	if next.OutputTokens > 0 {
		base.OutputTokens = next.OutputTokens
	}
	if next.ReasoningTokens > 0 {
		base.ReasoningTokens = next.ReasoningTokens
	}
	if next.CacheTokens > 0 {
		base.CacheTokens = next.CacheTokens
	}
	if next.CacheReadTokens > 0 {
		base.CacheReadTokens = next.CacheReadTokens
	}
	if next.CacheCreationTokens > 0 {
		base.CacheCreationTokens = next.CacheCreationTokens
	}
	if next.CacheWrite5mTokens > 0 {
		base.CacheWrite5mTokens = next.CacheWrite5mTokens
	}
	if next.CacheWrite1hTokens > 0 {
		base.CacheWrite1hTokens = next.CacheWrite1hTokens
	}
	base.CacheIncludedInInput = base.CacheIncludedInInput || next.CacheIncludedInInput
	base.CacheCreationInInput = base.CacheCreationInInput || next.CacheCreationInInput
	if next.UpstreamCostUSD != nil {
		base.UpstreamCostUSD = next.UpstreamCostUSD
		base.UpstreamCostSource = next.UpstreamCostSource
	}
	if next.TotalExplicit {
		base.TotalTokens = next.TotalTokens
		base.TotalExplicit = true
	} else {
		base.recomputeTotalIfNeeded()
	}
	return base
}

func (u *usageAccounting) recomputeTotalIfNeeded() {
	if u == nil || u.TotalExplicit {
		return
	}
	u.TotalTokens = u.InputTokens + u.OutputTokens + u.CacheReadTokens
}

func usageFromSSEBuffer(proto config.Protocol, body []byte) *usageAccounting {
	reader := streampkg.NewSSEReader(bytes.NewReader(body), 0)
	var usage *usageAccounting
	for {
		ev, err := reader.Next()
		if err != nil {
			break
		}
		if ev.IsComment || len(ev.Data) == 0 {
			continue
		}
		line := append([]byte("data: "), ev.Data...)
		if next := usageFromSSELine(proto, line); next != nil {
			usage = mergeUsageAccounting(usage, next)
		}
	}
	return usage
}

func usageFromSSELine(proto config.Protocol, line []byte) *usageAccounting {
	if !bytes.HasPrefix(line, []byte("data: ")) {
		return nil
	}
	payload := bytes.TrimSpace(line[6:])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil
	}
	switch proto {
	case config.ProtocolChat:
		return usageFromRawMap(objectField(raw, "usage"), proto)
	case config.ProtocolMessages:
		if usage := usageFromRawMap(objectField(raw, "usage"), proto); usage != nil {
			return usage
		}
		if msg := objectField(raw, "message"); msg != nil {
			return usageFromRawMap(objectField(msg, "usage"), proto)
		}
	case config.ProtocolResponses:
		if response := objectField(raw, "response"); response != nil {
			if usage := usageFromRawMap(objectField(response, "usage"), proto); usage != nil {
				return usage
			}
		}
		return usageFromRawMap(objectField(raw, "usage"), proto)
	}
	return nil
}

func usageFromRawMap(u map[string]any, _ config.Protocol) *usageAccounting {
	if len(u) == 0 {
		return nil
	}
	acct := &usageAccounting{}
	rawInputTokens := firstNumberField(u, "prompt_tokens", "input_tokens")
	acct.OutputTokens = firstNumberField(u, "completion_tokens", "output_tokens")
	acct.ReasoningTokens = reasoningTokens(u)
	acct.CacheReadTokens, acct.CacheIncludedInInput = cacheReadTokens(u)
	var cacheCreationIncluded bool
	acct.CacheCreationTokens, acct.CacheWrite5mTokens, acct.CacheWrite1hTokens, cacheCreationIncluded = cacheCreationBreakdown(u)
	acct.InputTokens = rawInputTokens
	if acct.CacheIncludedInInput && acct.CacheReadTokens > 0 {
		acct.InputTokens = maxInt(0, acct.InputTokens-acct.CacheReadTokens)
	}
	if !cacheCreationIncluded && acct.CacheCreationTokens > 0 {
		acct.InputTokens += acct.CacheCreationTokens
		acct.CacheCreationInInput = true
	} else if cacheCreationIncluded && acct.CacheCreationTokens > 0 {
		acct.CacheCreationInInput = true
	}
	if usd, src, ok := extractUpstreamCostUSD(u, nil); ok {
		acct.UpstreamCostUSD = &usd
		acct.UpstreamCostSource = src
	}
	// CacheTokens is intentionally the cache-read/hit amount only.
	acct.CacheTokens = acct.CacheReadTokens
	acct.TotalTokens = numberField(u, "total_tokens")
	acct.TotalExplicit = acct.TotalTokens > 0
	acct.recomputeTotalIfNeeded()
	return acct
}

func cacheReadTokens(u map[string]any) (int, bool) {
	direct, directKey := firstNumberFieldWithKey(u,
		"cache_read_input_tokens",
		"input_cache_read_tokens",
		"cache_read_tokens",
		"prompt_cache_hit_tokens",
		"prompt_cache_read_tokens",
		"cached_tokens",
	)
	directIncluded := directKey == "prompt_cache_hit_tokens" ||
		directKey == "prompt_cache_read_tokens" ||
		directKey == "cached_tokens"
	nested := 0
	for _, key := range []string{"prompt_tokens_details", "input_tokens_details"} {
		if details := objectField(u, key); details != nil {
			nested = maxInt(nested, firstNumberField(details,
				"cached_tokens",
				"cache_read_tokens",
				"cache_read_input_tokens",
				"input_cache_read_tokens",
				"read_tokens",
			))
		}
	}
	if nested > 0 {
		return maxInt(direct, nested), true
	}
	return direct, directIncluded
}

func cacheCreationTokens(u map[string]any) (int, bool) {
	total, _, _, included := cacheCreationBreakdown(u)
	return total, included
}

func cacheCreationBreakdown(u map[string]any) (total int, w5m int, w1h int, included bool) {
	var directKey string
	total, directKey = firstNumberFieldWithKey(u,
		"cache_creation_input_tokens",
		"cache_write_input_tokens",
		"input_cache_write_tokens",
		"cache_creation_tokens",
		"prompt_cache_miss_tokens",
		"prompt_cache_write_tokens",
	)
	directIncluded := directKey == "prompt_cache_miss_tokens" ||
		directKey == "prompt_cache_write_tokens"
	detailTotal := 0
	readBreakdown := func(details map[string]any) {
		for k, v := range details {
			n := numberValue(v)
			detailTotal += n
			lk := strings.ToLower(k)
			if strings.Contains(lk, "1h") || strings.Contains(lk, "12h") || strings.Contains(lk, "long") {
				w1h += n
			} else if strings.Contains(lk, "5m") || strings.Contains(lk, "30m") || strings.Contains(lk, "short") {
				w5m += n
			}
		}
	}
	if details := objectField(u, "cache_creation"); details != nil {
		readBreakdown(details)
	}
	if details := objectField(u, "cache_creation_input_tokens_details"); details != nil {
		readBreakdown(details)
	}
	total = maxInt(total, detailTotal)
	if w5m == 0 && w1h == 0 && total > 0 {
		w5m = total
	}
	nested := 0
	for _, key := range []string{"prompt_tokens_details", "input_tokens_details"} {
		if details := objectField(u, key); details != nil {
			nested = maxInt(nested, firstNumberField(details,
				"cache_creation_tokens",
				"cache_creation_input_tokens",
				"cache_write_tokens",
				"cache_write_input_tokens",
				"input_cache_write_tokens",
				"created_tokens",
			))
		}
	}
	if nested > 0 {
		total = maxInt(total, nested)
		if w5m == 0 && w1h == 0 {
			w5m = total
		}
		return total, w5m, w1h, true
	}
	return total, w5m, w1h, directIncluded
}

// reasoningTokens extracts the reasoning/thinking token count reported by
// upstream. OpenAI-style providers expose it as
// `completion_tokens_details.reasoning_tokens`; some providers emit it at the
// top level. It is already included in completion_tokens by the upstream, so
// it is tracked separately for visibility and not added to totals.
func reasoningTokens(u map[string]any) int {
	direct := firstNumberField(u,
		"reasoning_tokens",
		"reasoning",
		"thinking_tokens",
		"reasoning_output_tokens",
	)
	if direct > 0 {
		return direct
	}
	for _, key := range []string{"completion_tokens_details", "output_tokens_details"} {
		if details := objectField(u, key); details != nil {
			if n := firstNumberField(details,
				"reasoning_tokens",
				"reasoning",
				"thinking_tokens",
				"reasoning_output_tokens",
			); n > 0 {
				return n
			}
		}
	}
	return 0
}

func numberField(m map[string]any, key string) int {
	return numberValue(m[key])
}

func firstNumberField(m map[string]any, keys ...string) int {
	n, _ := firstNumberFieldWithKey(m, keys...)
	return n
}

func firstNumberFieldWithKey(m map[string]any, keys ...string) (int, string) {
	for _, key := range keys {
		if n := numberField(m, key); n > 0 {
			return n, key
		}
	}
	return 0, ""
}

func objectField(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func numberValue(v any) int {
	switch value := v.(type) {
	case float64:
		return int(value)
	case int:
		return value
	case int64:
		return int(value)
	case json.Number:
		n, _ := value.Int64()
		return int(n)
	case string:
		n, _ := strconv.ParseFloat(strings.TrimSpace(value), 64)
		return int(n)
	default:
		return 0
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func estimateUsageCost(route config.ModelRoute, usage *usageAccounting) float64 {
	if usage == nil || route.Pricing == nil {
		return 0
	}
	pricing := usagePricing(route)
	inputTokens := usage.InputTokens
	cost := float64(inputTokens)*pricing.Prompt +
		float64(usage.OutputTokens)*pricing.Completion +
		float64(usage.CacheReadTokens)*pricing.CacheRead
	if cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return cost
}

type pricingSnapshot struct {
	Prompt        float64
	Completion    float64
	CacheRead     float64
	CacheCreation float64
}

func usagePricing(route config.ModelRoute) pricingSnapshot {
	if route.Pricing == nil {
		return pricingSnapshot{}
	}
	return pricingSnapshot{
		Prompt:        priceField(route.Pricing, "prompt"),
		Completion:    priceField(route.Pricing, "completion"),
		CacheRead:     priceField(route.Pricing, "input_cache_read", "cache_read", "prompt_cache_read"),
		CacheCreation: priceField(route.Pricing, "input_cache_write", "cache_write", "prompt_cache_write", "input_cache_creation"),
	}
}

func priceField(pricing map[string]string, keys ...string) float64 {
	for _, key := range keys {
		raw := strings.TrimSpace(pricing[key])
		if raw == "" {
			continue
		}
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || v < 0 {
			continue
		}
		return v
	}
	return 0
}
