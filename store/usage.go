package store

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
)

const (
	OutcomeSuccess        = "success"
	OutcomeError          = "error"
	OutcomePartial        = "partial"
	OutcomeUnknown        = "outcome_unknown"
	BillingModeUpstream   = "upstream"
	BillingModeEstimated  = "estimated"
	BillingModeIncomplete = "incomplete"
	BillingModeUnknown    = "unknown"
)

// UsageLog represents a single logical gateway request and its billing outcome.
// Monetary amounts are stored as exact integer nanodollars (1 USD = 1e9 nano).
type UsageLog struct {
	ID                 uint      `json:"id"`
	RequestID          string    `json:"request_id"`
	TokenID            uint      `json:"token_id"`
	TokenName          string    `json:"token_name"`
	FinalChannel       string    `json:"final_channel"`
	KeyGroup           string    `json:"key_group,omitempty"`
	FinalKeyID         uint      `json:"final_key_id"`
	SessionIDHash      string    `json:"session_id_hash,omitempty"`
	Model              string    `json:"model"`
	UpstreamModel      string    `json:"upstream_model,omitempty"`
	InboundProtocol    string    `json:"inbound_protocol"`
	UpstreamProtocol   string    `json:"upstream_protocol,omitempty"`
	IPAddress          string    `json:"ip_address"`
	StatusCode         int       `json:"status_code"`
	OutcomeStatus      string    `json:"outcome_status"`
	AttemptCount       int       `json:"attempt_count"`
	DurationMs         int64     `json:"duration_ms"`
	FirstResponseMs    int64     `json:"first_response_ms"`
	TTFTMs             int64     `json:"ttft_ms"`
	Stream             bool      `json:"stream"`
	InputTokens        int       `json:"input_tokens"`
	OutputTokens       int       `json:"output_tokens"`
	ReasoningTokens    int       `json:"reasoning_tokens"`
	CacheReadTokens    int       `json:"cache_read_tokens"`
	CacheWrite5mTokens int       `json:"cache_write_5m_tokens"`
	CacheWrite1hTokens int       `json:"cache_write_1h_tokens"`
	TotalTokens        int       `json:"total_tokens"`
	BillingMode        string    `json:"billing_mode"`
	BillingSource      string    `json:"billing_source,omitempty"`
	ListCostNano       *int64    `json:"list_cost_nano,omitempty"`
	ActualCostNano     *int64    `json:"actual_cost_nano,omitempty"`
	AllowanceCostNano  *int64    `json:"allowance_cost_nano,omitempty"`
	GroupMultiplierBP  int64     `json:"group_multiplier_bp"`
	PriceSnapshotJSON  string    `json:"price_snapshot_json,omitempty"`
	ErrorType          string    `json:"error_type,omitempty"`
	ErrorDetail        string    `json:"error_detail,omitempty"`
	CreatedAt          time.Time `json:"created_at"`

	// Convenience compatibility display fields derived from nanodollar integers for UI/JSON:
	Group               string  `json:"group"`
	Protocol            string  `json:"protocol"`
	KeyID               uint    `json:"key_id"`
	CacheTokens         int     `json:"cache_tokens"`
	CacheCreationTokens int     `json:"cache_creation_tokens"`
	TotalCost           float64 `json:"total_cost"`
	ActualCost          float64 `json:"actual_cost"`
	AccountCost         float64 `json:"account_cost"`
	GroupMultiplier     float64 `json:"group_multiplier"`
	Error               string  `json:"error,omitempty"`
}

// RequestAttempt captures one upstream attempt for failover and auditability.
type RequestAttempt struct {
	ID               uint      `json:"id"`
	RequestID        string    `json:"request_id"`
	AttemptNo        int       `json:"attempt_no"`
	Channel          string    `json:"channel"`
	KeyID            uint      `json:"key_id"`
	UpstreamProtocol string    `json:"upstream_protocol,omitempty"`
	StatusCode       int       `json:"status_code"`
	OutcomeStatus    string    `json:"outcome_status"`
	DurationMs       int64     `json:"duration_ms"`
	ErrorType        string    `json:"error_type,omitempty"`
	ErrorDetail      string    `json:"error_detail,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// DollarsToNano converts USD float64 to exact rounded integer nanodollars.
func DollarsToNano(usd float64) int64 {
	if math.IsNaN(usd) || math.IsInf(usd, 0) {
		return 0
	}
	return int64(math.Round(usd * 1_000_000_000))
}

// NanoToDollars converts integer nanodollars to USD float64 for display only.
func NanoToDollars(nano int64) float64 {
	return float64(nano) / 1_000_000_000
}

type usageQueueMsg struct {
	entry    UsageLog
	attempts []RequestAttempt
	flushCh  chan struct{}
}

var (
	usageWorkerMu sync.Mutex
	usageCh       chan usageQueueMsg
	usageStopCh   chan struct{}
	usageDoneCh   chan struct{}
	droppedLogs                atomic.Int64
	persistFailures            atomic.Int64
	consecutivePersistFailures atomic.Int64
	lastPersistErr             atomic.Value // string
	insertUsageBatchFn         = insertUsageBatch
)

func startUsageWorker(queueSize int) {
	stopUsageWorker()
	if queueSize <= 0 {
		queueSize = 4096
	}
	droppedLogs.Store(0)
	persistFailures.Store(0)
	consecutivePersistFailures.Store(0)
	lastPersistErr.Store("")
	usageWorkerMu.Lock()
	ch := make(chan usageQueueMsg, queueSize)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	usageCh = ch
	usageStopCh = stopCh
	usageDoneCh = doneCh
	usageWorkerMu.Unlock()

	go runUsageFlusher(ch, stopCh, doneCh)
}

func stopUsageWorker() {
	usageWorkerMu.Lock()
	stopCh := usageStopCh
	doneCh := usageDoneCh
	usageCh = nil
	usageStopCh = nil
	usageDoneCh = nil
	usageWorkerMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

// DroppedUsageLogs returns the cumulative count of dropped or permanently failed usage log events.
func DroppedUsageLogs() int64 {
	return droppedLogs.Load()
}

// UsagePersistFailures returns the cumulative count of usage log items whose SQLite persistence failed after retries.
func UsagePersistFailures() int64 {
	return persistFailures.Load()
}

// ConsecutiveUsagePersistFailures returns how many recent persist operations failed without a subsequent success.
func ConsecutiveUsagePersistFailures() int64 {
	return consecutivePersistFailures.Load()
}

// LastUsagePersistError returns the most recent usage batch persistence error, if any.
func LastUsagePersistError() string {
	v, _ := lastPersistErr.Load().(string)
	return v
}

// QueuedUsageLogs returns the number of buffered usage log events waiting to be flushed.
func QueuedUsageLogs() int {
	usageWorkerMu.Lock()
	ch := usageCh
	usageWorkerMu.Unlock()
	if ch == nil {
		return 0
	}
	return len(ch)
}

func isCriticalUsageRecord(entry UsageLog) bool {
	if entry.OutcomeStatus == OutcomeUnknown {
		return true
	}
	if entry.ActualCostNano != nil && *entry.ActualCostNano > 0 {
		return true
	}
	if entry.AllowanceCostNano != nil && *entry.AllowanceCostNano > 0 {
		return true
	}
	if entry.ListCostNano != nil && *entry.ListCostNano > 0 {
		return true
	}
	return false
}

// RecordUsageAsync enqueues a usage log + attempt history without blocking request completion.
// Critical billing/unknown-outcome records fall back to synchronous durable writes when the queue is full.
func RecordUsageAsync(entry UsageLog, attempts []RequestAttempt) {
	entry = normalizeUsageLog(entry)

	usageWorkerMu.Lock()
	ch := usageCh
	usageWorkerMu.Unlock()

	msg := usageQueueMsg{entry: entry, attempts: attempts}
	if ch == nil {
		flushUsageBatch([]usageQueueMsg{msg})
		return
	}

	select {
	case ch <- msg:
	default:
		if isCriticalUsageRecord(entry) {
			flushUsageBatch([]usageQueueMsg{msg})
			return
		}
		n := droppedLogs.Add(1)
		if n == 1 || n%100 == 0 {
			log.Printf("warn: usage log queue full, dropped_total=%d", n)
		}
	}
}

// RecordUsageSync inserts a single usage log + attempts synchronously in a transaction.
func RecordUsageSync(entry UsageLog, attempts []RequestAttempt) error {
	entry = normalizeUsageLog(entry)
	return insertWithRetries([]usageQueueMsg{{entry: entry, attempts: attempts}}, 3)
}

// FlushUsageLogs waits until all currently queued async usage log events are persisted.
func FlushUsageLogs(ctx context.Context) {
	usageWorkerMu.Lock()
	ch := usageCh
	usageWorkerMu.Unlock()
	if ch == nil {
		return
	}
	done := make(chan struct{})
	select {
	case ch <- usageQueueMsg{flushCh: done}:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func insertWithRetries(items []usageQueueMsg, maxAttempts int) error {
	if len(items) == 0 {
		return nil
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err = insertUsageBatchFn(items); err == nil {
			consecutivePersistFailures.Store(0)
			return nil
		}
		if attempt+1 < maxAttempts {
			time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
		}
	}
	return err
}

func flushUsageBatch(items []usageQueueMsg) {
	if len(items) == 0 {
		return
	}
	err := insertWithRetries(items, 3)
	if err == nil {
		return
	}
	if len(items) > 1 {
		// Isolate poisoned records by retrying item-by-item so healthy rows survive.
		for _, item := range items {
			itemErr := insertWithRetries([]usageQueueMsg{item}, 2)
			if itemErr != nil {
				persistFailures.Add(1)
				consecutivePersistFailures.Add(1)
				droppedLogs.Add(1)
				lastPersistErr.Store(itemErr.Error())
				log.Printf("warn: insert usage record (%s) failed after retries: %v", item.entry.RequestID, itemErr)
			}
		}
		return
	}
	persistFailures.Add(1)
	consecutivePersistFailures.Add(1)
	droppedLogs.Add(1)
	lastPersistErr.Store(err.Error())
	log.Printf("warn: insert usage record (%s) failed after retries: %v", items[0].entry.RequestID, err)
}

func runUsageFlusher(ch <-chan usageQueueMsg, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	const maxBatch = 64
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var batch []usageQueueMsg
	flush := func(waiters ...chan struct{}) {
		if len(batch) > 0 {
			flushUsageBatch(batch)
			batch = batch[:0]
		}
		for _, w := range waiters {
			if w != nil {
				close(w)
			}
		}
	}

	for {
		select {
		case msg := <-ch:
			if msg.flushCh != nil {
				flush(msg.flushCh)
				continue
			}
			batch = append(batch, msg)
			if len(batch) >= maxBatch {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-stopCh:
			var waiters []chan struct{}
			for {
				select {
				case msg := <-ch:
					if msg.flushCh != nil {
						waiters = append(waiters, msg.flushCh)
					} else {
						batch = append(batch, msg)
						if len(batch) >= maxBatch {
							flush()
						}
					}
				default:
					flush(waiters...)
					return
				}
			}
		}
	}
}

func insertUsageBatch(items []usageQueueMsg) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := getWriteDB().Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	logStmt, err := tx.Prepare(`
		INSERT INTO usage_logs (
			request_id, token_id, token_name, final_channel, key_group, final_key_id, session_id_hash,
			model, upstream_model, inbound_protocol, upstream_protocol, ip_address,
			status_code, outcome_status, attempt_count, duration_ms, first_response_ms, ttft_ms,
			stream, input_tokens, output_tokens, reasoning_tokens,
			cache_read_tokens, cache_write_5m_tokens, cache_write_1h_tokens, total_tokens,
			billing_mode, billing_source, list_cost_nano, actual_cost_nano, allowance_cost_nano,
			group_multiplier_bp, price_snapshot_json, error_type, error_detail, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer logStmt.Close()

	attStmt, err := tx.Prepare(`
		INSERT INTO request_attempts (
			request_id, attempt_no, channel, key_id, upstream_protocol,
			status_code, outcome_status, duration_ms, error_type, error_detail, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer attStmt.Close()

	for _, item := range items {
		e := item.entry
		if _, err := logStmt.Exec(
			e.RequestID, e.TokenID, e.TokenName, e.FinalChannel, e.KeyGroup, e.FinalKeyID, e.SessionIDHash,
			e.Model, e.UpstreamModel, e.InboundProtocol, e.UpstreamProtocol, e.IPAddress,
			e.StatusCode, e.OutcomeStatus, e.AttemptCount, e.DurationMs, e.FirstResponseMs, e.TTFTMs,
			boolToInt(e.Stream), e.InputTokens, e.OutputTokens, e.ReasoningTokens,
			e.CacheReadTokens, e.CacheWrite5mTokens, e.CacheWrite1hTokens, e.TotalTokens,
			e.BillingMode, e.BillingSource, nullableInt64(e.ListCostNano), nullableInt64(e.ActualCostNano), nullableInt64(e.AllowanceCostNano),
			e.GroupMultiplierBP, e.PriceSnapshotJSON, e.ErrorType, e.ErrorDetail, e.CreatedAt,
		); err != nil {
			return err
		}
		for idx, att := range item.attempts {
			attNo := att.AttemptNo
			if attNo <= 0 {
				attNo = idx + 1
			}
			ts := att.CreatedAt
			if ts.IsZero() {
				ts = e.CreatedAt
			}
			if _, err := attStmt.Exec(
				e.RequestID, attNo, att.Channel, att.KeyID, att.UpstreamProtocol,
				att.StatusCode, att.OutcomeStatus, att.DurationMs, att.ErrorType, att.ErrorDetail, ts,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func normalizeUsageLog(e UsageLog) UsageLog {
	if strings.TrimSpace(e.RequestID) == "" {
		if h, err := security.GenerateRandomHex(12); err == nil {
			e.RequestID = "req-" + h
		} else {
			e.RequestID = fmt.Sprintf("req-%d", time.Now().UnixNano())
		}
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	if e.FinalChannel == "" && e.Group != "" {
		e.FinalChannel = e.Group
	}
	if e.KeyGroup == "" {
		if e.Group != "" {
			e.KeyGroup = e.Group
		} else {
			e.KeyGroup = e.FinalChannel
		}
	}
	if e.FinalKeyID == 0 && e.KeyID > 0 {
		e.FinalKeyID = e.KeyID
	}
	if e.InboundProtocol == "" && e.Protocol != "" {
		e.InboundProtocol = e.Protocol
	}
	if e.OutcomeStatus == "" {
		if e.StatusCode > 0 && e.StatusCode < http.StatusBadRequest {
			e.OutcomeStatus = OutcomeSuccess
		} else if e.StatusCode >= http.StatusBadRequest {
			e.OutcomeStatus = OutcomeError
		} else {
			e.OutcomeStatus = OutcomeUnknown
		}
	}
	if e.AttemptCount <= 0 {
		e.AttemptCount = 1
	}
	if e.BillingMode == "" {
		e.BillingMode = BillingModeUnknown
	}
	if e.GroupMultiplierBP <= 0 {
		e.GroupMultiplierBP = 10000
	}
	if e.ErrorDetail == "" && e.Error != "" {
		e.ErrorDetail = e.Error
	}
	return e
}

// PruneUsageLogs removes expired rows beyond retention days and trims oldest rows above max_rows.
func PruneUsageLogs(ctx context.Context) (int64, error) {
	cfg := config.Get()
	var totalDeleted int64

	if cfg.UsageRetentionDays > 0 {
		cutoff := time.Now().UTC().AddDate(0, 0, -cfg.UsageRetentionDays)
		for {
			res, err := getWriteDB().ExecContext(ctx, `
				DELETE FROM usage_logs
				WHERE id IN (
					SELECT id FROM usage_logs WHERE created_at < ? ORDER BY id ASC LIMIT 2000
				)`, cutoff)
			if err != nil {
				return totalDeleted, err
			}
			n, _ := res.RowsAffected()
			totalDeleted += n
			if n < 2000 {
				break
			}
		}
	}

	if cfg.UsageMaxRows > 0 {
		for {
			var total int64
			if err := getReadDB().QueryRowContext(ctx, `SELECT count(*) FROM usage_logs`).Scan(&total); err != nil {
				return totalDeleted, err
			}
			excess := total - int64(cfg.UsageMaxRows)
			if excess <= 0 {
				break
			}
			limit := excess
			if limit > 2000 {
				limit = 2000
			}
			res, err := getWriteDB().ExecContext(ctx, `
				DELETE FROM usage_logs
				WHERE id IN (
					SELECT id FROM usage_logs ORDER BY id ASC LIMIT ?
				)`, limit)
			if err != nil {
				return totalDeleted, err
			}
			n, _ := res.RowsAffected()
			totalDeleted += n
			if n == 0 {
				break
			}
		}
	}
	return totalDeleted, nil
}

// TokenUsageAggregate captures per-token request, token, and spend counters.
type TokenUsageAggregate struct {
	TokenID        uint  `json:"token_id"`
	Requests       int64 `json:"requests"`
	InputTokens    int64 `json:"input_tokens"`
	OutputTokens   int64 `json:"output_tokens"`
	TotalTokens    int64 `json:"total_tokens"`
	ActualCostNano int64 `json:"actual_cost_nano"`
}

// GetTokenUsageAggregates aggregates usage_logs grouped by token_id.
func GetTokenUsageAggregates(ctx context.Context, tokenIDs []uint, since *time.Time) (map[uint]TokenUsageAggregate, error) {
	out := make(map[uint]TokenUsageAggregate)
	if len(tokenIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(tokenIDs))
	args := make([]any, 0, len(tokenIDs)+1)
	for i, id := range tokenIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := `SELECT token_id, count(*), coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0), coalesce(sum(total_tokens),0), coalesce(sum(actual_cost_nano),0) FROM usage_logs WHERE token_id IN (` + strings.Join(placeholders, ",") + `)`
	if since != nil {
		query += ` AND created_at >= ?`
		args = append(args, since.UTC())
	}
	query += ` GROUP BY token_id`

	rows, err := getReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r TokenUsageAggregate
		if err := rows.Scan(&r.TokenID, &r.Requests, &r.InputTokens, &r.OutputTokens, &r.TotalTokens, &r.ActualCostNano); err != nil {
			return nil, err
		}
		out[r.TokenID] = r
	}
	return out, rows.Err()
}

// KeyUsageAggregate captures per-key usage counters.
type KeyUsageAggregate struct {
	Requests     int64 `json:"requests"`
	InputTokens  int64 `json:"inputTokens"`
	OutputTokens int64 `json:"outputTokens"`
	TotalTokens  int64 `json:"totalTokens"`
}

// GetKeyUsageStats returns aggregate usage metrics for a key since the optional timestamp.
func GetKeyUsageStats(ctx context.Context, keyID uint, since *time.Time) (KeyUsageAggregate, error) {
	var out KeyUsageAggregate
	query := `SELECT count(*), coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0), coalesce(sum(total_tokens),0) FROM usage_logs WHERE final_key_id = ?`
	args := []any{keyID}
	if since != nil {
		query += ` AND created_at >= ?`
		args = append(args, since.UTC())
	}
	err := getReadDB().QueryRowContext(ctx, query, args...).Scan(&out.Requests, &out.InputTokens, &out.OutputTokens, &out.TotalTokens)
	return out, err
}

// UsageFilter filters paginated usage_logs queries.
type UsageFilter struct {
	Model         string
	Protocol      string
	Channel       string
	Token         string
	Group         string
	Status        string
	OutcomeStatus string
	BillingMode   string
	SessionIDHash string
	Stream        string
	QueryText     string
	Start         *time.Time
	End           *time.Time
	Page          int
	PageSize      int
	SortBy        string
	SortOrder     string
}

// UsageSummary contains aggregate totals for a filtered usage view.
type UsageSummary struct {
	TotalCalls          int64   `json:"total_calls"`
	SuccessCalls        int64   `json:"success_calls"`
	ErrorCalls          int64   `json:"error_calls"`
	RPM                 int64   `json:"rpm"`
	TPM                 int64   `json:"tpm"`
	AvgDurationMs       float64 `json:"avg_duration_ms"`
	InputTokens         int64   `json:"input_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	ReasoningTokens     int64   `json:"reasoning_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	CacheCreationTokens int64   `json:"cache_creation_tokens"`
	CacheTokens         int64   `json:"cache_tokens"`
	TotalTokens         int64   `json:"total_tokens"`
	TotalCost           float64 `json:"total_cost"`
	ActualCost          float64 `json:"actual_cost"`
	AccountCost         float64 `json:"account_cost"`
}

// UsagePageResult returns paginated usage logs and summary totals.
type UsagePageResult struct {
	Items    []UsageLog
	Total    int64
	Page     int
	PageSize int
	Summary  UsageSummary
}

// QueryUsageLogs returns filtered, sorted, paginated usage logs plus today's summary.
func QueryUsageLogs(ctx context.Context, f UsageFilter) (UsagePageResult, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 {
		f.PageSize = 25
	}
	if f.PageSize > 200 {
		f.PageSize = 200
	}
	whereClause, args := buildUsageWhere(f)

	var total int64
	if err := getReadDB().QueryRowContext(ctx, `SELECT count(*) FROM usage_logs`+whereClause, args...).Scan(&total); err != nil {
		return UsagePageResult{}, err
	}

	sortCol := "created_at"
	switch f.SortBy {
	case "created_at", "duration_ms", "status_code", "model", "inbound_protocol", "final_channel":
		sortCol = f.SortBy
	case "protocol":
		sortCol = "inbound_protocol"
	}
	sortDir := "DESC"
	if strings.EqualFold(f.SortOrder, "asc") {
		sortDir = "ASC"
	}

	pageArgs := append(append([]any(nil), args...), f.PageSize, (f.Page-1)*f.PageSize)
	rows, err := getReadDB().QueryContext(ctx, `
		SELECT `+usageSelectColumns+`
		FROM usage_logs`+whereClause+` ORDER BY `+sortCol+` `+sortDir+`, id `+sortDir+` LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return UsagePageResult{}, err
	}
	defer rows.Close()

	items := make([]UsageLog, 0)
	for rows.Next() {
		item, scanErr := scanUsageLogRow(rows)
		if scanErr != nil {
			return UsagePageResult{}, scanErr
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return UsagePageResult{}, err
	}

	sumFilter := f
	if sumFilter.Start == nil && sumFilter.End == nil {
		now := time.Now().UTC()
		todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		sumFilter.Start = &todayStart
	}
	summary, err := queryUsageSummary(ctx, sumFilter)
	if err != nil {
		return UsagePageResult{}, err
	}

	return UsagePageResult{
		Items:    items,
		Total:    total,
		Page:     f.Page,
		PageSize: f.PageSize,
		Summary:  summary,
	}, nil
}

// GetUsageLogAttempts returns detailed attempt hops for a given request_id.
func GetUsageLogAttempts(ctx context.Context, requestID string) ([]RequestAttempt, error) {
	rows, err := getReadDB().QueryContext(ctx, `
		SELECT id, request_id, attempt_no, channel, key_id, upstream_protocol,
		       status_code, outcome_status, duration_ms, error_type, error_detail, created_at
		FROM request_attempts WHERE request_id = ? ORDER BY attempt_no ASC`, strings.TrimSpace(requestID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestAttempt
	for rows.Next() {
		var a RequestAttempt
		if err := rows.Scan(
			&a.ID, &a.RequestID, &a.AttemptNo, &a.Channel, &a.KeyID, &a.UpstreamProtocol,
			&a.StatusCode, &a.OutcomeStatus, &a.DurationMs, &a.ErrorType, &a.ErrorDetail, &a.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DashboardStats bundles global dashboard observability metrics.
type DashboardStats struct {
	TotalCalls               int64            `json:"total_calls"`
	TodayCalls               int64            `json:"today_calls"`
	LastHourCalls            int64            `json:"last_hour_calls"`
	SuccessCalls             int64            `json:"success_calls"`
	ErrorCalls               int64            `json:"error_calls"`
	SuccessRate              float64          `json:"success_rate"`
	ErrorRate                float64          `json:"error_rate"`
	RPM                      int64            `json:"rpm"`
	TPM                      int64            `json:"tpm"`
	QPS                      float64          `json:"qps"`
	ByStatus                 []StatusBucket   `json:"by_status"`
	ByModel                  []ModelBucket    `json:"by_model"`
	ByProtocol               []ProtocolBucket `json:"by_protocol"`
	ByChannel                []ChannelBucket  `json:"by_channel"`
	AvgDurationMs            float64          `json:"avg_duration_ms"`
	P50DurationMs            int64            `json:"p50_duration_ms"`
	P95DurationMs            int64            `json:"p95_duration_ms"`
	P99DurationMs            int64            `json:"p99_duration_ms"`
	Timeline                 []TimelineBucket `json:"timeline"`
	LatencyBuckets           []LatencyBucket  `json:"latency_buckets"`
	Keys                     int64            `json:"keys"`
	EnabledKeys              int64            `json:"enabled_keys"`
	Tokens                   int64            `json:"tokens"`
	EnabledTokens            int64            `json:"enabled_tokens"`
	TodayInputTokens         int64            `json:"today_input_tokens"`
	TodayOutputTokens        int64            `json:"today_output_tokens"`
	TodayReasoningTokens     int64            `json:"today_reasoning_tokens"`
	TodayCacheTokens         int64            `json:"today_cache_tokens"`
	TodayCacheReadTokens     int64            `json:"today_cache_read_tokens"`
	TodayCacheCreationTokens int64            `json:"today_cache_creation_tokens"`
	TodayTotalTokens         int64            `json:"today_total_tokens"`
	TotalInputTokens         int64            `json:"total_input_tokens"`
	TotalOutputTokens        int64            `json:"total_output_tokens"`
	TotalReasoningTokens     int64            `json:"total_reasoning_tokens"`
	TotalCacheTokens         int64            `json:"total_cache_tokens"`
	TotalCacheReadTokens     int64            `json:"total_cache_read_tokens"`
	TotalCacheCreationTokens int64            `json:"total_cache_creation_tokens"`
	TotalTokens              int64            `json:"total_tokens"`
	TodayTotalCost           float64          `json:"today_total_cost"`
	TodayActualCost          float64          `json:"today_actual_cost"`
	TodayAccountCost         float64          `json:"today_account_cost"`
	TotalCost                float64          `json:"total_cost"`
	TotalActualCost          float64          `json:"total_actual_cost"`
	TotalAccountCost         float64          `json:"total_account_cost"`
	Recent                   []UsageLog       `json:"recent"`
	DBStats                  DBStats          `json:"db_stats"`
}

type StatusBucket struct {
	StatusCode int   `json:"status_code"`
	Cnt        int64 `json:"count"`
}
type ModelBucket struct {
	Model string `json:"model"`
	Cnt   int64  `json:"count"`
}
type ProtocolBucket struct {
	Protocol string `json:"protocol"`
	Cnt      int64  `json:"count"`
}
type ChannelBucket struct {
	Channel string `json:"channel"`
	Cnt     int64  `json:"count"`
}
type TimelineBucket struct {
	Bucket      string  `json:"bucket"`
	Total       int64   `json:"total"`
	Success     int64   `json:"success"`
	Errors      int64   `json:"errors"`
	AvgDuration float64 `json:"avg_duration_ms"`
}
type LatencyBucket struct {
	Range string `json:"range"`
	Count int64  `json:"count"`
}

// GetDashboardStats computes global dashboard statistics from SQLite.
func GetDashboardStats(ctx context.Context) (DashboardStats, error) {
	now := time.Now().UTC()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	lastMinute := now.Add(-time.Minute)
	lastHour := now.Add(-time.Hour)
	last24h := now.Add(-24 * time.Hour)

	r := getReadDB()
	var ds DashboardStats
	var totalListNano, totalActualNano, totalAllowNano int64
	err := r.QueryRowContext(ctx, `
		SELECT count(*),
		       coalesce(sum(case when status_code < 400 then 1 else 0 end), 0),
		       coalesce(sum(case when status_code >= 400 then 1 else 0 end), 0),
		       coalesce(avg(duration_ms), 0),
		       coalesce(sum(input_tokens), 0),
		       coalesce(sum(output_tokens), 0),
		       coalesce(sum(reasoning_tokens), 0),
		       coalesce(sum(cache_read_tokens), 0),
		       coalesce(sum(cache_write_5m_tokens + cache_write_1h_tokens), 0),
		       coalesce(sum(total_tokens), 0),
		       coalesce(sum(coalesce(list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(actual_cost_nano, list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(allowance_cost_nano, actual_cost_nano, list_cost_nano, 0)), 0)
		FROM usage_logs`).Scan(
		&ds.TotalCalls, &ds.SuccessCalls, &ds.ErrorCalls, &ds.AvgDurationMs,
		&ds.TotalInputTokens, &ds.TotalOutputTokens, &ds.TotalReasoningTokens,
		&ds.TotalCacheReadTokens, &ds.TotalCacheCreationTokens, &ds.TotalTokens,
		&totalListNano, &totalActualNano, &totalAllowNano,
	)
	if err != nil {
		return ds, err
	}
	ds.TotalCacheTokens = ds.TotalCacheReadTokens
	ds.TotalCost = NanoToDollars(totalListNano)
	ds.TotalActualCost = NanoToDollars(totalActualNano)
	ds.TotalAccountCost = NanoToDollars(totalAllowNano)
	if ds.TotalCalls > 0 {
		ds.SuccessRate = float64(ds.SuccessCalls) / float64(ds.TotalCalls)
		ds.ErrorRate = float64(ds.ErrorCalls) / float64(ds.TotalCalls)
	}

	var todayListNano, todayActualNano, todayAllowNano int64
	_ = r.QueryRowContext(ctx, `
		SELECT count(*),
		       coalesce(sum(input_tokens), 0),
		       coalesce(sum(output_tokens), 0),
		       coalesce(sum(reasoning_tokens), 0),
		       coalesce(sum(cache_read_tokens), 0),
		       coalesce(sum(cache_write_5m_tokens + cache_write_1h_tokens), 0),
		       coalesce(sum(total_tokens), 0),
		       coalesce(sum(coalesce(list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(actual_cost_nano, list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(allowance_cost_nano, actual_cost_nano, list_cost_nano, 0)), 0)
		FROM usage_logs WHERE created_at >= ?`, todayStart).Scan(
		&ds.TodayCalls, &ds.TodayInputTokens, &ds.TodayOutputTokens, &ds.TodayReasoningTokens,
		&ds.TodayCacheReadTokens, &ds.TodayCacheCreationTokens, &ds.TodayTotalTokens,
		&todayListNano, &todayActualNano, &todayAllowNano,
	)
	ds.TodayCacheTokens = ds.TodayCacheReadTokens
	ds.TodayTotalCost = NanoToDollars(todayListNano)
	ds.TodayActualCost = NanoToDollars(todayActualNano)
	ds.TodayAccountCost = NanoToDollars(todayAllowNano)

	_ = r.QueryRowContext(ctx, `SELECT count(*) FROM usage_logs WHERE created_at >= ?`, lastHour).Scan(&ds.LastHourCalls)
	_ = r.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(total_tokens), 0) FROM usage_logs WHERE created_at >= ?`, lastMinute).Scan(&ds.RPM, &ds.TPM)
	ds.QPS = float64(ds.RPM) / 60.0

	if rows, qErr := r.QueryContext(ctx, `SELECT status_code, count(*) FROM usage_logs GROUP BY status_code`); qErr == nil {
		for rows.Next() {
			var b StatusBucket
			if rows.Scan(&b.StatusCode, &b.Cnt) == nil {
				ds.ByStatus = append(ds.ByStatus, b)
			}
		}
		_ = rows.Close()
	}
	if rows, qErr := r.QueryContext(ctx, `SELECT model, count(*) as cnt FROM usage_logs GROUP BY model ORDER BY cnt DESC LIMIT 50`); qErr == nil {
		for rows.Next() {
			var b ModelBucket
			if rows.Scan(&b.Model, &b.Cnt) == nil {
				ds.ByModel = append(ds.ByModel, b)
			}
		}
		_ = rows.Close()
	}
	if rows, qErr := r.QueryContext(ctx, `SELECT inbound_protocol, count(*) FROM usage_logs GROUP BY inbound_protocol`); qErr == nil {
		for rows.Next() {
			var b ProtocolBucket
			if rows.Scan(&b.Protocol, &b.Cnt) == nil {
				ds.ByProtocol = append(ds.ByProtocol, b)
			}
		}
		_ = rows.Close()
	}
	if rows, qErr := r.QueryContext(ctx, `SELECT final_channel, count(*) FROM usage_logs GROUP BY final_channel`); qErr == nil {
		for rows.Next() {
			var b ChannelBucket
			if rows.Scan(&b.Channel, &b.Cnt) == nil {
				ds.ByChannel = append(ds.ByChannel, b)
			}
		}
		_ = rows.Close()
	}

	var durations []int64
	if rows, qErr := r.QueryContext(ctx, `SELECT duration_ms FROM usage_logs WHERE duration_ms > 0 ORDER BY duration_ms ASC LIMIT 10000`); qErr == nil {
		for rows.Next() {
			var d int64
			if rows.Scan(&d) == nil {
				durations = append(durations, d)
			}
		}
		_ = rows.Close()
	}
	ds.P50DurationMs = percentileInt64(durations, 0.50)
	ds.P95DurationMs = percentileInt64(durations, 0.95)
	ds.P99DurationMs = percentileInt64(durations, 0.99)

	if rows, qErr := r.QueryContext(ctx, `
		SELECT strftime('%Y-%m-%d %H:00', created_at) as bucket,
		       count(*) as total,
		       coalesce(sum(case when status_code < 400 then 1 else 0 end), 0) as success,
		       coalesce(sum(case when status_code >= 400 then 1 else 0 end), 0) as errors,
		       coalesce(avg(duration_ms), 0) as avg_dur
		FROM usage_logs WHERE created_at >= ?
		GROUP BY bucket ORDER BY bucket ASC`, last24h); qErr == nil {
		for rows.Next() {
			var b TimelineBucket
			if rows.Scan(&b.Bucket, &b.Total, &b.Success, &b.Errors, &b.AvgDuration) == nil {
				ds.Timeline = append(ds.Timeline, b)
			}
		}
		_ = rows.Close()
	}

	var b1, b2, b3, b4, b5 int64
	_ = r.QueryRowContext(ctx, `
		SELECT coalesce(sum(case when duration_ms >= 0 and duration_ms <= 249 then 1 else 0 end), 0),
		       coalesce(sum(case when duration_ms >= 250 and duration_ms <= 500 then 1 else 0 end), 0),
		       coalesce(sum(case when duration_ms >= 501 and duration_ms <= 1000 then 1 else 0 end), 0),
		       coalesce(sum(case when duration_ms >= 1001 and duration_ms <= 3000 then 1 else 0 end), 0),
		       coalesce(sum(case when duration_ms >= 3001 then 1 else 0 end), 0)
		FROM usage_logs`).Scan(&b1, &b2, &b3, &b4, &b5)
	ds.LatencyBuckets = []LatencyBucket{
		{Range: "<250ms", Count: b1},
		{Range: "250-500ms", Count: b2},
		{Range: "500ms-1s", Count: b3},
		{Range: "1-3s", Count: b4},
		{Range: ">3s", Count: b5},
	}

	ds.Keys, ds.EnabledKeys = CountKeys()
	ds.Tokens, ds.EnabledTokens = CountTokens()
	ds.DBStats = Stats(ctx)

	if rows, qErr := r.QueryContext(ctx, `SELECT `+usageSelectColumns+` FROM usage_logs ORDER BY id DESC LIMIT 50`); qErr == nil {
		for rows.Next() {
			if item, sErr := scanUsageLogRow(rows); sErr == nil {
				ds.Recent = append(ds.Recent, item)
			}
		}
		_ = rows.Close()
	}
	return ds, nil
}

func queryUsageSummary(ctx context.Context, f UsageFilter) (UsageSummary, error) {
	whereClause, args := buildUsageWhere(f)
	r := getReadDB()
	var s UsageSummary
	var listNano, actualNano, allowNano int64
	err := r.QueryRowContext(ctx, `
		SELECT count(*),
		       coalesce(sum(case when status_code < 400 then 1 else 0 end), 0),
		       coalesce(sum(case when status_code >= 400 then 1 else 0 end), 0),
		       coalesce(avg(duration_ms), 0),
		       coalesce(sum(input_tokens), 0),
		       coalesce(sum(output_tokens), 0),
		       coalesce(sum(reasoning_tokens), 0),
		       coalesce(sum(cache_read_tokens), 0),
		       coalesce(sum(cache_write_5m_tokens + cache_write_1h_tokens), 0),
		       coalesce(sum(total_tokens), 0),
		       coalesce(sum(coalesce(list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(actual_cost_nano, list_cost_nano, 0)), 0),
		       coalesce(sum(coalesce(allowance_cost_nano, actual_cost_nano, list_cost_nano, 0)), 0)
		FROM usage_logs`+whereClause, args...).Scan(
		&s.TotalCalls, &s.SuccessCalls, &s.ErrorCalls, &s.AvgDurationMs,
		&s.InputTokens, &s.OutputTokens, &s.ReasoningTokens,
		&s.CacheReadTokens, &s.CacheCreationTokens, &s.TotalTokens,
		&listNano, &actualNano, &allowNano,
	)
	if err != nil {
		return s, err
	}
	s.CacheTokens = s.CacheReadTokens
	s.TotalCost = NanoToDollars(listNano)
	s.ActualCost = NanoToDollars(actualNano)
	s.AccountCost = NanoToDollars(allowNano)

	lastMinute := time.Now().UTC().Add(-time.Minute)
	rpmFilter := f
	if rpmFilter.Start == nil || lastMinute.After(*rpmFilter.Start) {
		rpmFilter.Start = &lastMinute
	}
	rpmWhere, rpmArgs := buildUsageWhere(rpmFilter)
	_ = r.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(total_tokens), 0) FROM usage_logs`+rpmWhere, rpmArgs...).Scan(&s.RPM, &s.TPM)
	return s, nil
}

func buildUsageWhere(f UsageFilter) (string, []any) {
	var conds []string
	var args []any

	if v := strings.TrimSpace(f.Model); v != "" {
		conds = append(conds, "model = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Protocol); v != "" {
		conds = append(conds, "inbound_protocol = ?")
		args = append(args, v)
	}
	ch := strings.TrimSpace(f.Channel)
	if ch == "" {
		ch = strings.TrimSpace(f.Group)
	}
	if ch != "" {
		conds = append(conds, "final_channel = ?")
		args = append(args, ch)
	}
	if v := strings.TrimSpace(f.Token); v != "" {
		conds = append(conds, "token_name = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.OutcomeStatus); v != "" {
		conds = append(conds, "outcome_status = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.BillingMode); v != "" {
		conds = append(conds, "billing_mode = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.SessionIDHash); v != "" {
		conds = append(conds, "session_id_hash = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Status); v != "" {
		switch v {
		case "success":
			conds = append(conds, "status_code < 400")
		case "error":
			conds = append(conds, "status_code >= 400")
		default:
			if code, err := strconv.Atoi(v); err == nil {
				conds = append(conds, "status_code = ?")
				args = append(args, code)
			}
		}
	}
	if v := strings.TrimSpace(f.Stream); v != "" {
		if v == "true" || v == "1" {
			conds = append(conds, "stream = 1")
		} else if v == "false" || v == "0" {
			conds = append(conds, "stream = 0")
		}
	}
	if v := strings.TrimSpace(f.QueryText); v != "" {
		like := "%" + v + "%"
		conds = append(conds, "(model LIKE ? OR inbound_protocol LIKE ? OR token_name LIKE ? OR final_channel LIKE ? OR request_id LIKE ? OR ip_address LIKE ? OR error_detail LIKE ? OR session_id_hash LIKE ?)")
		args = append(args, like, like, like, like, like, like, like, like)
	}
	if f.Start != nil {
		conds = append(conds, "created_at >= ?")
		args = append(args, f.Start.UTC())
	}
	if f.End != nil {
		conds = append(conds, "created_at <= ?")
		args = append(args, f.End.UTC())
	}

	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const usageSelectColumns = `
	id, request_id, token_id, token_name, final_channel, key_group, final_key_id, session_id_hash,
	model, upstream_model, inbound_protocol, upstream_protocol, ip_address,
	status_code, outcome_status, attempt_count, duration_ms, first_response_ms, ttft_ms,
	stream, input_tokens, output_tokens, reasoning_tokens,
	cache_read_tokens, cache_write_5m_tokens, cache_write_1h_tokens, total_tokens,
	billing_mode, billing_source, list_cost_nano, actual_cost_nano, allowance_cost_nano,
	group_multiplier_bp, price_snapshot_json, error_type, error_detail, created_at`

func scanUsageLogRow(s rowScanner) (UsageLog, error) {
	var (
		u          UsageLog
		streamInt  int
		listNano   sql.NullInt64
		actualNano sql.NullInt64
		allowNano  sql.NullInt64
	)
	err := s.Scan(
		&u.ID, &u.RequestID, &u.TokenID, &u.TokenName, &u.FinalChannel, &u.KeyGroup, &u.FinalKeyID, &u.SessionIDHash,
		&u.Model, &u.UpstreamModel, &u.InboundProtocol, &u.UpstreamProtocol, &u.IPAddress,
		&u.StatusCode, &u.OutcomeStatus, &u.AttemptCount, &u.DurationMs, &u.FirstResponseMs, &u.TTFTMs,
		&streamInt, &u.InputTokens, &u.OutputTokens, &u.ReasoningTokens,
		&u.CacheReadTokens, &u.CacheWrite5mTokens, &u.CacheWrite1hTokens, &u.TotalTokens,
		&u.BillingMode, &u.BillingSource, &listNano, &actualNano, &allowNano,
		&u.GroupMultiplierBP, &u.PriceSnapshotJSON, &u.ErrorType, &u.ErrorDetail, &u.CreatedAt,
	)
	if err != nil {
		return UsageLog{}, err
	}
	u.Stream = streamInt != 0
	u.ListCostNano = nullInt64Ptr(listNano)
	u.ActualCostNano = nullInt64Ptr(actualNano)
	u.AllowanceCostNano = nullInt64Ptr(allowNano)

	// Populate display compatibility aliases:
	if u.KeyGroup != "" {
		u.Group = u.KeyGroup
	} else {
		u.Group = u.FinalChannel
	}
	u.Protocol = u.InboundProtocol
	u.KeyID = u.FinalKeyID
	u.CacheTokens = u.CacheReadTokens
	u.CacheCreationTokens = u.CacheWrite5mTokens + u.CacheWrite1hTokens
	if u.ListCostNano != nil {
		u.TotalCost = NanoToDollars(*u.ListCostNano)
	}
	if u.ActualCostNano != nil {
		u.ActualCost = NanoToDollars(*u.ActualCostNano)
	}
	if u.AllowanceCostNano != nil {
		u.AccountCost = NanoToDollars(*u.AllowanceCostNano)
	}
	u.GroupMultiplier = float64(u.GroupMultiplierBP) / 10000.0
	u.Error = u.ErrorDetail
	return u, nil
}

func percentileInt64(values []int64, p float64) int64 {
	if len(values) == 0 {
		return 0
	}
	if p <= 0 {
		return values[0]
	}
	if p >= 1 {
		return values[len(values)-1]
	}
	idx := int(math.Ceil(float64(len(values))*p)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx]
}
