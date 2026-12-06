package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/protocol"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

const (
	ctxPolicyKey             = "_gw_policy"
	ctxAttemptTrackerKey     = "_gw_attempt_tracker"
	ctxSessionOptsKey        = "_gw_session_opts"
	ctxReasoningFieldKey     = "_gw_reasoning_field"
	ctxRequestReservedKey    = "_gw_request_reserved"
	ctxUpstreamDispatchedKey = "_gw_upstream_dispatched"
)

type requestPolicyContext struct {
	tok               *store.Token
	rawSessionID      string
	sessionSource     string
	prefixFingerprint string
	prefixSessionHash string
	stateful          bool
	statefulReason    string
	prevResponseID    string
}

func extractRequestPolicyContext(c *gin.Context, inbound config.Protocol, rawBody []byte) *requestPolicyContext {
	pol := &requestPolicyContext{}
	if tokAny, exists := c.Get("token"); exists {
		if tok, ok := tokAny.(*store.Token); ok {
			pol.tok = tok
		}
	}
	pol.rawSessionID, pol.sessionSource = pool.ExtractClientSessionID(c.Request.Header, rawBody)
	pol.stateful, pol.statefulReason = protocol.HasStatefulConstraint(inbound, rawBody)
	if inbound == config.ProtocolResponses && len(rawBody) > 0 {
		var probe struct {
			PreviousResponseID string `json:"previous_response_id"`
		}
		if json.Unmarshal(rawBody, &probe) == nil {
			pol.prevResponseID = strings.TrimSpace(probe.PreviousResponseID)
		}
	}
	if pol.rawSessionID == "" && !pol.stateful && pol.prevResponseID == "" && config.Get().AutoPrefixSessionAffinity {
		if fp, _ := pool.ExtractPrefixFingerprint(inbound, rawBody); fp != "" {
			pol.prefixFingerprint = fp
			pol.sessionSource = "prefix_fingerprint"
		}
	}
	c.Set(ctxPolicyKey, pol)
	return pol
}

func checkModelAccessPolicy(c *gin.Context, pol *requestPolicyContext, route config.ModelRoute) bool {
	if pol == nil || pol.tok == nil {
		return true
	}
	if len(pol.tok.AllowedModels) == 0 {
		return true
	}
	if pool.ModelAllowed(pol.tok, route.ID) {
		return true
	}
	if route.CanonicalID != "" && pool.ModelAllowed(pol.tok, route.CanonicalID) {
		return true
	}
	releaseReservedRequest(c)
	writeOpenAIError(c, http.StatusForbidden, "model_not_allowed",
		"this token is not allowed to use model: "+route.ID)
	return false
}

// checkChannelPolicy verifies per-token channel/group permissions.
// It returns (allowed, skipAsPermissionDenied, policyFailureResult).
func checkChannelPolicy(pol *requestPolicyContext, _ int, _ config.Upstream, group string) (allowed bool, permDenied bool, policyErr *attemptResult) {
	if pol == nil || pol.tok == nil {
		return true, false, nil
	}
	if !pool.GroupAllowed(pol.tok, group) {
		return false, true, nil
	}
	return true, false, nil
}

func pickChannelAttempts(c *gin.Context, p *pool.Picker, pol *requestPolicyContext, route config.ModelRoute, group string) ([]store.Key, *attemptResult) {
	var tokenID uint
	var rawSess, prefixFP, prevResp, statefulReason string
	if pol != nil {
		if pol.tok != nil {
			tokenID = pol.tok.ID
		}
		rawSess = pol.rawSessionID
		prefixFP = pol.prefixFingerprint
		prevResp = pol.prevResponseID
		statefulReason = pol.statefulReason
	}
	opts := pool.SessionPickOptions{
		TokenID:            tokenID,
		ChannelOrGroup:     group,
		RouteID:            route.ID,
		RawSessionID:       rawSess,
		PrefixFingerprint:  prefixFP,
		PreviousResponseID: prevResp,
		StatefulReason:     statefulReason,
	}
	attempts, sessHash, err := p.ResolveSessionAttempts(opts)
	if sessHash != "" {
		if pol != nil && pol.sessionSource == "prefix_fingerprint" {
			pol.prefixSessionHash = sessHash
		}
		if t := getAttemptTracker(c); t != nil {
			t.sessionIDHash = sessHash
		}
	}
	if err != nil {
		if errors.Is(err, pool.ErrStateLockedKeyUnavailable) {
			return nil, &attemptResult{
				Status:    http.StatusConflict,
				Err:       err,
				ErrorType: "session_state_locked",
				Retryable: false,
			}
		}
		return nil, &attemptResult{
			Status:    http.StatusServiceUnavailable,
			Err:       err,
			Retryable: true,
		}
	}
	c.Set(ctxSessionOptsKey, opts)
	return attempts, nil
}

var preservedHarnessPrefixes = []string{
	"opencode",
	"claude",
	"codex",
	"hermes",
	"pi",
	"cursor",
	"windsurf",
	"cline",
	"roo",
	"anthropic",
	"openai",
}

func isGenericOrEmptyUA(ua string) bool {
	trimmed := strings.TrimSpace(strings.ToLower(ua))
	if trimmed == "" || strings.HasPrefix(trimmed, "go-http-client") {
		return true
	}
	return false
}

func isPreservedHarnessUA(ua string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(ua)), func(r rune) bool {
		switch r {
		case ' ', '\t', '/', ';', '(', ')', ',':
			return true
		}
		return false
	})
	for _, tok := range tokens {
		for _, p := range preservedHarnessPrefixes {
			if tok == p || strings.HasPrefix(tok, p+"-") || strings.HasPrefix(tok, p+"_") {
				return true
			}
		}
	}
	return false
}

// sanitizeSessionHeaderValue rejects empty, overly long, or non-visible ASCII
// session IDs so untrusted values (e.g. prompt_cache_key with CR/LF) cannot
// poison outbound header encoding or key failure counters.
func sanitizeSessionHeaderValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

// effectiveOutboundSessionID returns the session ID that should be sent to
// OpenCode Go in x-opencode-session when no explicit client session header is
// present. Implicit prefix-affinity hashes are only forwarded when
// INJECT_PREFIX_OPENCODE_SESSION is enabled; otherwise applyGatewayOutboundHeaders
// synthesizes a unique per-request gw-<hex> ID to satisfy Go's session check.
func effectiveOutboundSessionID(pol *requestPolicyContext, cfg *config.Config) string {
	if pol == nil {
		return ""
	}
	if pol.rawSessionID != "" {
		return pol.rawSessionID
	}
	if pol.prefixSessionHash != "" && cfg != nil && cfg.InjectPrefixOpenCodeSession {
		return "pfp-" + pol.prefixSessionHash
	}
	return ""
}

// applyGatewayOutboundHeaders copies safe client headers while enforcing UA and
// protocol-appropriate session compliance.
func applyGatewayOutboundHeaders(dst, src http.Header, cfg *config.Config, upstream config.Upstream, proto config.Protocol, rawSessionID string) {
	copyForwardHeaders(dst, src)

	inUA := src.Get("User-Agent")
	if isPreservedHarnessUA(inUA) {
		dst.Set("User-Agent", inUA)
	} else if isGenericOrEmptyUA(inUA) && cfg != nil && cfg.InjectMissingUA && strings.TrimSpace(cfg.GatewayUA) != "" {
		dst.Set("User-Agent", strings.TrimSpace(cfg.GatewayUA))
	}

	// Cross-protocol Chat/Responses -> Messages requests arrive without an
	// Anthropic version header; supply the standard API version so Anthropic-
	// compatible upstreams do not reject them.
	if proto == config.ProtocolMessages && strings.TrimSpace(dst.Get("anthropic-version")) == "" {
		dst.Set("anthropic-version", "2023-06-01")
	}

	// Never forward OpenCode-specific session headers to non-Go channels (e.g. Ollama).
	if upstream != config.UpstreamGo {
		dst.Del("x-opencode-session")
		return
	}

	// Embeddings and Decisions never have synthetic x-opencode-session forced upon them.
	if proto == config.ProtocolEmbeddings || proto == config.ProtocolSystemOne {
		return
	}

	// OpenCode Go strictly requires x-opencode-session (or x-session-id on chat/messages/responses)
	// on all generative endpoints; requests without one fail with HTTP 400 MissingSessionID.
	if strings.TrimSpace(dst.Get("x-opencode-session")) != "" {
		return
	}
	if proto != config.ProtocolGenerateContent && strings.TrimSpace(dst.Get("x-session-id")) != "" {
		return
	}
	if s := sanitizeSessionHeaderValue(rawSessionID); s != "" {
		dst.Set("x-opencode-session", s)
		return
	}
	if hexID, err := security.GenerateRandomHex(8); err == nil && hexID != "" {
		dst.Set("x-opencode-session", "gw-"+hexID)
		return
	}
	dst.Set("x-opencode-session", "gw-session")
}

// allowChannelFailover reports whether the outer channel loop may try the next
// configured upstream. Stateful requests that already dispatched an upstream call
// must never silently migrate to another channel.
func allowChannelFailover(c *gin.Context, pol *requestPolicyContext, result attemptResult, ui, total int) bool {
	if !result.Retryable || ui+1 >= total {
		return false
	}
	if pol != nil && pol.stateful && c != nil && c.GetBool(ctxUpstreamDispatchedKey) {
		return false
	}
	return true
}

type outboundWriteTracker struct {
	wroteAny atomic.Bool
}

func withOutboundWriteTrace(ctx context.Context) (context.Context, *outboundWriteTracker) {
	tr := &outboundWriteTracker{}
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() { tr.wroteAny.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { tr.wroteAny.Store(true) },
	}
	return httptrace.WithClientTrace(ctx, trace), tr
}

func (t *outboundWriteTracker) WroteAny() bool {
	return t != nil && t.wroteAny.Load()
}

type doErrorClassification struct {
	Status         int
	ErrorType      string
	OutcomeStatus  string
	Message        string
	OutcomeUnknown bool
	Terminal       bool
	MarkKeyFail    bool
}

func isDialBeforeWriteError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial"
	}
	return false
}

// classifyUpstreamDoError distinguishes client cancellation, pre-send dial failures,
// and ambiguous post-transmission failures (timeouts, EOF, connection reset after bytes
// were written to the socket, which MUST NOT be replayed).
func classifyUpstreamDoError(parentCtx context.Context, err error, wrote bool) doErrorClassification {
	if parentCtx != nil && errors.Is(parentCtx.Err(), context.Canceled) {
		return doErrorClassification{
			Status:        statusClientClosedRequest,
			ErrorType:     "client_closed_request",
			OutcomeStatus: store.OutcomeError,
			Message:       "client canceled request",
			Terminal:      true,
		}
	}
	if errors.Is(err, context.Canceled) {
		return doErrorClassification{
			Status:        statusClientClosedRequest,
			ErrorType:     "client_closed_request",
			OutcomeStatus: store.OutcomeError,
			Message:       "client canceled request",
			Terminal:      true,
		}
	}
	var netErr net.Error
	isDialErr := isDialBeforeWriteError(err)
	isTimeout := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout() && !isDialErr)
	if isTimeout {
		if wrote {
			return doErrorClassification{
				Status:         http.StatusGatewayTimeout,
				ErrorType:      "upstream_timeout",
				OutcomeStatus:  store.OutcomeUnknown,
				Message:        "upstream request timed out (outcome unknown; not replayed)",
				OutcomeUnknown: true,
				Terminal:       true,
				MarkKeyFail:    false,
			}
		}
		return doErrorClassification{
			Status:        http.StatusGatewayTimeout,
			ErrorType:     "upstream_timeout",
			OutcomeStatus: store.OutcomeError,
			Message:       "upstream timed out before request transmission: " + err.Error(),
			MarkKeyFail:   true,
		}
	}
	if wrote && !isDialErr {
		return doErrorClassification{
			Status:         http.StatusBadGateway,
			ErrorType:      "upstream_outcome_unknown",
			OutcomeStatus:  store.OutcomeUnknown,
			Message:        "upstream transport failed after request transmission (outcome unknown; not replayed): " + err.Error(),
			OutcomeUnknown: true,
			Terminal:       true,
			MarkKeyFail:    false,
		}
	}
	return doErrorClassification{
		Status:        http.StatusBadGateway,
		ErrorType:     "upstream_error",
		OutcomeStatus: store.OutcomeError,
		Message:       "failed to reach upstream: " + err.Error(),
		MarkKeyFail:   true,
	}
}

func bindSuccessfulSession(c *gin.Context, p *pool.Picker, key *store.Key, inbound config.Protocol, body []byte) {
	if c == nil || p == nil || key == nil || key.ID == 0 {
		return
	}
	optsAny, ok := c.Get(ctxSessionOptsKey)
	if !ok {
		return
	}
	opts, ok := optsAny.(pool.SessionPickOptions)
	if !ok {
		return
	}
	p.BindSession(opts, key.ID)

	if inbound == config.ProtocolResponses && len(body) > 0 {
		if respID := extractResponseIDFromBody(body); respID != "" {
			p.BindResponseID(opts.TokenID, opts.ChannelOrGroup, respID, key.ID)
		}
	}
}

func extractResponseIDFromBody(body []byte) string {
	var top struct {
		ID       string `json:"id"`
		Response *struct {
			ID string `json:"id"`
		} `json:"response"`
	}
	if json.Unmarshal(body, &top) == nil {
		if top.ID != "" {
			return top.ID
		}
		if top.Response != nil && top.Response.ID != "" {
			return top.Response.ID
		}
	}
	// Fallback: scan SSE data lines (e.g. response.created / response.completed events).
	for _, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var ev struct {
			ID       string `json:"id"`
			Response *struct {
				ID string `json:"id"`
			} `json:"response"`
		}
		if json.Unmarshal([]byte(payload), &ev) == nil {
			if ev.Response != nil && ev.Response.ID != "" {
				return ev.Response.ID
			}
			if ev.ID != "" {
				return ev.ID
			}
		}
	}
	return ""
}
