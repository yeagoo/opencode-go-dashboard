package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

const maxUsageBodyBytes = 1 << 20 // 1 MiB

type officialQuotaWindow struct {
	Status   string  `json:"status"`
	Percent  float64 `json:"percent"`
	ResetsAt string  `json:"resetsAt"`
}

type officialUsagePayload struct {
	Usage *struct {
		Rolling *officialQuotaWindow `json:"rolling,omitempty"`
		Weekly  *officialQuotaWindow `json:"weekly,omitempty"`
		Monthly *officialQuotaWindow `json:"monthly,omitempty"`
	} `json:"usage,omitempty"`
	Rolling *officialQuotaWindow `json:"rolling,omitempty"`
	Weekly  *officialQuotaWindow `json:"weekly,omitempty"`
	Monthly *officialQuotaWindow `json:"monthly,omitempty"`
	Plan    string               `json:"plan,omitempty"`
}

// normalizedQuotaSnapshot is persisted to keys.quota_snapshot_json and consumed
// both by the Admin UI and by pool.Picker.MarkFailureWithQuota.
type normalizedQuotaSnapshot struct {
	Quota struct {
		Rolling normalizedQuotaBucket `json:"rolling"`
		Weekly  normalizedQuotaBucket `json:"weekly"`
		Monthly normalizedQuotaBucket `json:"monthly"`
	} `json:"quota"`
	Plan string `json:"plan,omitempty"`
}

type normalizedQuotaBucket struct {
	Status       string  `json:"status"`
	UsagePercent float64 `json:"usagePercent"`
	ResetInSec   int64   `json:"resetInSec"`
	ResetsAt     string  `json:"resetsAt,omitempty"`
}

var (
	quotaSFMu sync.Mutex
	quotaSF   = make(map[uint]*quotaInFlight)
)

type quotaInFlight struct {
	done chan struct{}
	res  QuotaSyncResult
	err  error
}

// QuotaSyncResult summarizes the result of polling a key's official /v1/usage endpoint.
type QuotaSyncResult struct {
	KeyID     uint              `json:"key_id"`
	Supported bool              `json:"supported"`
	Expired   bool              `json:"expired"`
	Status    string            `json:"status"`
	Update    store.QuotaUpdate `json:"update"`
}

// StartQuotaSyncBackground polls enabled Go credentials on interval (default 180s).
func StartQuotaSyncBackground(ctx context.Context, p *pool.Picker) {
	sec := config.Get().QuotaSyncIntervalSec
	if sec <= 0 {
		sec = 180
	}
	interval := time.Duration(sec) * time.Second
	go func() {
		// Short initial delay so startup finishes binding HTTP before background polling.
		select {
		case <-time.After(10 * time.Second):
			SyncGoChannelQuotas(ctx, p)
		case <-ctx.Done():
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				SyncGoChannelQuotas(ctx, p)
			case <-ctx.Done():
				return
			}
		}
	}()
}

// SyncGoChannelQuotas polls /inference/go/v1/usage for all enabled Go keys cleanly.
func SyncGoChannelQuotas(ctx context.Context, p *pool.Picker) []pool.QuotaCheckResult {
	return pool.CheckGroupQuotas(p, "go", func(k store.Key) (bool, error) {
		if k.Channel != "go" {
			return false, nil
		}
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := RefreshKeyQuotaSingleflight(checkCtx, k.ID)
		return res.Expired, err
	}, 4)
}

// RefreshKeyQuotaSingleflight deduplicates concurrent /v1/usage polls for the same key ID.
func RefreshKeyQuotaSingleflight(ctx context.Context, keyID uint) (QuotaSyncResult, error) {
	quotaSFMu.Lock()
	if inFlight, ok := quotaSF[keyID]; ok {
		quotaSFMu.Unlock()
		select {
		case <-inFlight.done:
			return inFlight.res, inFlight.err
		case <-ctx.Done():
			return QuotaSyncResult{KeyID: keyID}, ctx.Err()
		}
	}
	flight := &quotaInFlight{done: make(chan struct{})}
	quotaSF[keyID] = flight
	quotaSFMu.Unlock()

	res, err := refreshKeyQuotaOnce(ctx, keyID)
	flight.res = res
	flight.err = err
	close(flight.done)

	quotaSFMu.Lock()
	delete(quotaSF, keyID)
	quotaSFMu.Unlock()
	return res, err
}

func refreshKeyQuotaOnce(ctx context.Context, keyID uint) (QuotaSyncResult, error) {
	k, err := store.GetKeyByID(keyID)
	if err != nil {
		return QuotaSyncResult{KeyID: keyID}, err
	}
	if k.Channel != "go" {
		return QuotaSyncResult{
			KeyID:     k.ID,
			Supported: false,
			Status:    "unsupported_channel",
		}, nil
	}

	usageURL := goUsageEndpointURL()
	if _, err := upstream.ValidateUpstreamURL(usageURL); err != nil {
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "error"}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, usageURL, nil)
	if err != nil {
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "error"}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(k.Value))
	req.Header.Set("Accept", "application/json")
	ua := strings.TrimSpace(config.Get().GatewayUA)
	if ua == "" {
		ua = "opencode-go-gateway/2.0"
	}
	req.Header.Set("User-Agent", ua)

	resp, err := upstream.NewClientForProxy(k.ProxyURL).Do(req)
	if err != nil {
		now := time.Now().UTC()
		store.UpdateKeyQuota(k.ID, store.QuotaUpdate{
			RollingPct:        k.RollingPct,
			RollingStatus:     k.RollingStatus,
			RollingResetAt:    k.RollingResetAt,
			WeeklyPct:         k.WeeklyPct,
			WeeklyStatus:      k.WeeklyStatus,
			WeeklyResetAt:     k.WeeklyResetAt,
			MonthlyPct:        k.MonthlyPct,
			MonthlyStatus:     k.MonthlyStatus,
			MonthlyResetAt:    k.MonthlyResetAt,
			QuotaSnapshotJSON: k.QuotaSnapshotJSON,
			QuotaCheckedAt:    now,
			QuotaError:        "quota poll network error: " + err.Error(),
		})
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "network_error"}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUsageBodyBytes))
	if err != nil {
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "read_error"}, err
	}

	now := time.Now().UTC()
	if resp.StatusCode == http.StatusUnauthorized {
		errMsg := extractOpenCodeErrMessage(body, "HTTP 401 unauthorized credential")
		store.UpdateKeyQuota(k.ID, store.QuotaUpdate{
			QuotaCheckedAt: now,
			QuotaError:     errMsg,
		})
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Expired: true, Status: "unauthorized"}, errors.New(errMsg)
	}

	if resp.StatusCode == http.StatusForbidden {
		errType, errMsg := classifyOpenCode403(body)
		store.UpdateKeyQuota(k.ID, store.QuotaUpdate{
			QuotaCheckedAt: now,
			QuotaError:     errType + ": " + errMsg,
		})
		if errType == "EntitlementError" {
			// Subscription inactive/canceled: co-cool quota_scope for 10m so retries skip safely.
			until := now.Add(10 * time.Minute)
			store.SetKeyFailure(k.ID, k.FailCount+1, &until)
			store.CooldownQuotaScope(k.Channel, k.QuotaScope, until, errMsg)
		}
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "forbidden"}, fmt.Errorf("%s: %s", errType, errMsg)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errMsg := fmt.Sprintf("HTTP %d from usage endpoint", resp.StatusCode)
		store.UpdateKeyQuota(k.ID, store.QuotaUpdate{
			RollingPct:        k.RollingPct,
			RollingStatus:     k.RollingStatus,
			RollingResetAt:    k.RollingResetAt,
			WeeklyPct:         k.WeeklyPct,
			WeeklyStatus:      k.WeeklyStatus,
			WeeklyResetAt:     k.WeeklyResetAt,
			MonthlyPct:        k.MonthlyPct,
			MonthlyStatus:     k.MonthlyStatus,
			MonthlyResetAt:    k.MonthlyResetAt,
			QuotaSnapshotJSON: k.QuotaSnapshotJSON,
			QuotaCheckedAt:    now,
			QuotaError:        errMsg,
		})
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "upstream_error"}, errors.New(errMsg)
	}

	var parsed officialUsagePayload
	if err := json.Unmarshal(body, &parsed); err != nil {
		store.UpdateKeyQuota(k.ID, store.QuotaUpdate{
			QuotaCheckedAt: now,
			QuotaError:     "decode usage response: " + err.Error(),
		})
		return QuotaSyncResult{KeyID: k.ID, Supported: true, Status: "decode_error"}, err
	}

	rolling := parsed.Rolling
	weekly := parsed.Weekly
	monthly := parsed.Monthly
	if parsed.Usage != nil {
		if parsed.Usage.Rolling != nil {
			rolling = parsed.Usage.Rolling
		}
		if parsed.Usage.Weekly != nil {
			weekly = parsed.Usage.Weekly
		}
		if parsed.Usage.Monthly != nil {
			monthly = parsed.Usage.Monthly
		}
	}

	upd := store.QuotaUpdate{
		QuotaCheckedAt: now,
		PlanTier:       strings.TrimSpace(parsed.Plan),
	}
	var snap normalizedQuotaSnapshot
	snap.Plan = upd.PlanTier

	var blockedUntil time.Time
	var blockedNames []string

	applyWin := func(name string, w *officialQuotaWindow, pctOut **float64, statusOut *string, resetOut **time.Time, snapBucket *normalizedQuotaBucket) {
		if w == nil {
			return
		}
		pct := w.Percent
		st := strings.ToLower(strings.TrimSpace(w.Status))
		if st == "" {
			if pct >= 100 {
				st = "rate-limited"
			} else {
				st = "ok"
			}
		}
		*pctOut = &pct
		*statusOut = st

		var resetAt *time.Time
		var resetSec int64
		if ts := strings.TrimSpace(w.ResetsAt); ts != "" {
			if t, parseErr := time.Parse(time.RFC3339, ts); parseErr == nil {
				utc := t.UTC()
				resetAt = &utc
				if d := int64(utc.Sub(now).Seconds()); d > 0 {
					resetSec = d
				}
			}
		}
		*resetOut = resetAt
		*snapBucket = normalizedQuotaBucket{
			Status:       st,
			UsagePercent: pct,
			ResetInSec:   resetSec,
			ResetsAt:     strings.TrimSpace(w.ResetsAt),
		}

		// Window blocks traffic if explicitly "rate-limited" OR >= 100%.
		if st == "rate-limited" || pct >= 100 {
			blockedNames = append(blockedNames, name)
			candidate := now.Add(60 * time.Second)
			if resetAt != nil && resetAt.After(now) {
				candidate = *resetAt
			}
			if candidate.After(blockedUntil) {
				blockedUntil = candidate
			}
		}
	}

	applyWin("rolling", rolling, &upd.RollingPct, &upd.RollingStatus, &upd.RollingResetAt, &snap.Quota.Rolling)
	applyWin("weekly", weekly, &upd.WeeklyPct, &upd.WeeklyStatus, &upd.WeeklyResetAt, &snap.Quota.Weekly)
	applyWin("monthly", monthly, &upd.MonthlyPct, &upd.MonthlyStatus, &upd.MonthlyResetAt, &snap.Quota.Monthly)

	snapBytes, _ := json.Marshal(snap)
	upd.QuotaSnapshotJSON = string(snapBytes)
	store.UpdateKeyQuota(k.ID, upd)

	statusStr := "ok"
	if len(blockedNames) > 0 && !blockedUntil.IsZero() {
		statusStr = "rate-limited"
		store.SetKeyFailure(k.ID, k.FailCount, &blockedUntil)
		if k.QuotaScope != "" {
			store.CooldownQuotaScope(k.Channel, k.QuotaScope, blockedUntil, "rate-limited: "+strings.Join(blockedNames, ","))
		}
		log.Printf("quota sync: key %d (%s) rate-limited on [%s], cooled until %s", k.ID, k.ValuePreview, strings.Join(blockedNames, ","), blockedUntil.Format(time.RFC3339))
	}

	return QuotaSyncResult{
		KeyID:     k.ID,
		Supported: true,
		Status:    statusStr,
		Update:    upd,
	}, nil
}

func goUsageEndpointURL() string {
	base := strings.TrimRight(strings.TrimSpace(config.Get().GoBaseURL), "/")
	if base == "" {
		base = "https://opencode.ai/inference/go"
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/usage"
	}
	return base + "/v1/usage"
}

func classifyOpenCode403(body []byte) (errType, msg string) {
	var raw struct {
		Error *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &raw); err == nil && raw.Error != nil {
		t := strings.TrimSpace(raw.Error.Type)
		m := strings.TrimSpace(raw.Error.Message)
		if t != "" || m != "" {
			return nonEmptyQuotaStr(t, "ForbiddenError"), nonEmptyQuotaStr(m, string(body))
		}
	}
	return "ForbiddenError", extractOpenCodeErrMessage(body, "HTTP 403 forbidden")
}

func extractOpenCodeErrMessage(body []byte, fallback string) string {
	var raw struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &raw); err == nil && raw.Error != nil && strings.TrimSpace(raw.Error.Message) != "" {
		return strings.TrimSpace(raw.Error.Message)
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 256 {
		s = s[:256]
	}
	if s != "" {
		return s
	}
	return fallback
}

func isQuotaStale(checkedAt *time.Time) bool {
	if checkedAt == nil || checkedAt.IsZero() {
		return true
	}
	sec := config.Get().QuotaSyncIntervalSec
	if sec <= 0 {
		sec = 180
	}
	return time.Since(*checkedAt) > time.Duration(sec*2)*time.Second
}

func nonEmptyQuotaStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
