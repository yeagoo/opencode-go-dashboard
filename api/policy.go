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
	trimmed := strings.TrimSpace(strings.ToLower(ua))
	for _, p := range preservedHarnessPrefixes {
		if strings.Contains(trimmed, p) {
			return true
		}
	}
	return false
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

	// Embeddings and Decisions never have synthetic x-opencode-session forced upon them.
	if proto == config.ProtocolEmbeddings || proto == config.ProtocolSystemOne {
		return
	}

	// OpenCode Go Google Gemini endpoints reject requests without x-opencode-session.
	if proto == config.ProtocolGenerateContent && upstream == config.UpstreamGo {
		if strings.TrimSpace(dst.Get("x-opencode-session")) == "" {
			if strings.TrimSpace(rawSessionID) != "" {
				dst.Set("x-opencode-session", strings.TrimSpace(rawSessionID))
			} else {
				dst.Set("x-opencode-session", "gw-session")
			}
		}
		return
	}

	// Optional experiment: when explicitly enabled, forward hashed implicit prefix session
	// as x-opencode-session for Go chat/messages/responses ONLY if the client supplied no
	// native session header.
	if cfg != nil && cfg.InjectPrefixOpenCodeSession && upstream == config.UpstreamGo &&
		strings.HasPrefix(rawSessionID, "pfp-") &&
		!hasClientSessionHeader(src) &&
		strings.TrimSpace(dst.Get("x-opencode-session")) == "" {
		dst.Set("x-opencode-session", rawSessionID)
	}
}

func hasClientSessionHeader(h http.Header) bool {
	if h == nil {
		return false
	}
	for _, name := range []string{"x-opencode-session", "x-session-id", "anthropic-session-id", "x-claude-session"} {
		if strings.TrimSpace(h.Get(name)) != "" {
			return true
		}
	}
	return false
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
