package api

import (
	"encoding/json"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

// costRequestMeta supplies runtime predicates used by OpenCode cost multipliers
// and tiered context-window overrides.
type costRequestMeta struct {
	ServiceTier string
	Batch       bool
}

type billingComputation struct {
	BillingMode       string
	BillingSource     string
	ListCostNano      int64
	ActualCostNano    int64
	AllowanceCostNano int64
	GroupMultiplierBP int64
	PriceSnapshotJSON string
}

type openCodeCostDoc struct {
	Text        *openCodeTextCost  `json:"text"`
	Multipliers []openCodeMultRule `json:"multipliers"`
}

type openCodeTextCost struct {
	Input  *openCodeRateNode `json:"input"`
	Output *openCodeRateNode `json:"output"`
}

type openCodeRateNode struct {
	Price     *float64            `json:"price"`
	Reasoning *float64            `json:"reasoning"`
	Cache     *openCodeCacheRates `json:"cache"`
	Overrides []openCodeOverride  `json:"overrides"`
}

type openCodeCacheRates struct {
	Read  *float64        `json:"read"`
	Write json.RawMessage `json:"write"`
}

type openCodeOverride struct {
	When      map[string]any      `json:"when"`
	Price     *float64            `json:"price"`
	Reasoning *float64            `json:"reasoning"`
	Cache     *openCodeCacheRates `json:"cache"`
}

type openCodeMultRule struct {
	When   map[string]any  `json:"when"`
	Factor json.RawMessage `json:"factor"`
}

// extractUpstreamCostUSD checks OpenCode usage objects and response headers for
// authoritative upstream-reported USD billing amounts.
func extractUpstreamCostUSD(u map[string]any, headers http.Header) (usd float64, source string, ok bool) {
	if len(u) > 0 {
		if v, exists := floatValue(u["cost"]); exists && v >= 0 {
			return v, "usage.cost", true
		}
		if oc := objectField(u, "opencode"); len(oc) > 0 {
			for _, k := range []string{"cost_usd", "cost", "total_cost_usd"} {
				if v, exists := floatValue(oc[k]); exists && v >= 0 {
					return v, "usage.opencode." + k, true
				}
			}
		}
	}
	if headers != nil {
		for _, hk := range []string{"X-OpenCode-Cost", "X-Usage-Cost"} {
			if raw := strings.TrimSpace(headers.Get(hk)); raw != "" {
				if v, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
					return v, "header:" + strings.ToLower(hk), true
				}
			}
		}
	}
	return 0, "", false
}

// computeBilling computes exact integer nanodollar list cost, actual cost,
// allowance cost, and billing provenance from CostJSON/Pricing or upstream usage.cost.
func computeBilling(route config.ModelRoute, usage *usageAccounting, meta costRequestMeta, groupMult float64, now time.Time) billingComputation {
	if usage == nil {
		usage = &usageAccounting{}
	}
	if groupMult <= 0 || math.IsNaN(groupMult) || math.IsInf(groupMult, 0) {
		groupMult = 1.0
	}
	multBP := int64(math.Round(groupMult * 10000))
	if multBP <= 0 {
		multBP = 10000
	}

	listNano, snapJSON, hasPricing := computeCatalogListNano(route, usage, meta, now)
	actualNano := applyBasisPointsNano(listNano, multBP)
	allowanceNano := actualNano

	mode := store.BillingModeEstimated
	source := ""
	if usage.UpstreamCostUSD != nil {
		mode = store.BillingModeUpstream
		source = usage.UpstreamCostSource
		if source == "" {
			source = "usage.cost"
		}
		upstreamNano := store.DollarsToNano(*usage.UpstreamCostUSD)
		actualNano = applyBasisPointsNano(upstreamNano, multBP)
		if !hasPricing {
			listNano = upstreamNano
		}
		allowanceNano = actualNano
	} else if !hasPricing || (listNano == 0 && usage.InputTokens == 0 && usage.OutputTokens == 0) {
		mode = store.BillingModeUnknown
	}

	return billingComputation{
		BillingMode:       mode,
		BillingSource:     source,
		ListCostNano:      listNano,
		ActualCostNano:    actualNano,
		AllowanceCostNano: allowanceNano,
		GroupMultiplierBP: multBP,
		PriceSnapshotJSON: snapJSON,
	}
}

func computeCatalogListNano(route config.ModelRoute, usage *usageAccounting, meta costRequestMeta, now time.Time) (int64, string, bool) {
	if raw := strings.TrimSpace(route.CostJSON); raw != "" && raw != "{}" && raw != "null" {
		var doc openCodeCostDoc
		if json.Unmarshal([]byte(raw), &doc) == nil && doc.Text != nil {
			if nano, snap, ok := computeOpenCodeTextCostNano(&doc, usage, meta, now); ok {
				return nano, snap, true
			}
		}
	}

	// Legacy fallback: route.Pricing holds per-token USD float strings (matches historical billing semantics).
	if len(route.Pricing) == 0 {
		return 0, "", false
	}
	p := usagePricing(route)
	if p.Prompt == 0 && p.Completion == 0 && p.CacheRead == 0 {
		return 0, "", false
	}
	costUSD := float64(usage.InputTokens)*p.Prompt +
		float64(usage.OutputTokens)*p.Completion +
		float64(usage.CacheReadTokens)*p.CacheRead
	if costUSD < 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		costUSD = 0
	}
	snap, _ := json.Marshal(map[string]any{
		"source":             "pricing_map",
		"prompt_per_tok":     p.Prompt,
		"completion_per_tok": p.Completion,
		"cache_read_per_tok": p.CacheRead,
	})
	return store.DollarsToNano(costUSD), string(snap), true
}

func computeOpenCodeTextCostNano(doc *openCodeCostDoc, usage *usageAccounting, meta costRequestMeta, now time.Time) (int64, string, bool) {
	if doc == nil || doc.Text == nil {
		return 0, "", false
	}
	write5m := usage.CacheWrite5mTokens
	write1h := usage.CacheWrite1hTokens
	if write5m == 0 && write1h == 0 && usage.CacheCreationTokens > 0 {
		write5m = usage.CacheCreationTokens
	}
	uncachedInput := usage.InputTokens
	if usage.CacheCreationInInput && (write5m+write1h) > 0 && uncachedInput >= (write5m+write1h) {
		uncachedInput -= (write5m + write1h)
	}
	totalContext := uncachedInput + usage.CacheReadTokens + write5m + write1h
	ctxEval := multiplierEvalContext{
		ContextTokens: totalContext,
		ServiceTier:   strings.TrimSpace(meta.ServiceTier),
		Batch:         meta.Batch,
		UTCNow:        now.UTC(),
	}

	var inPricePer1M, outPricePer1M, reasonPricePer1M, cacheReadPer1M, cacheWrite5mPer1M, cacheWrite1hPer1M float64
	hasRate := false
	overrideApplied := false

	if inNode := doc.Text.Input; inNode != nil {
		if inNode.Price != nil {
			inPricePer1M = *inNode.Price
			hasRate = true
		}
		if inNode.Cache != nil {
			if inNode.Cache.Read != nil {
				cacheReadPer1M = *inNode.Cache.Read
				hasRate = true
			}
			w5, w1 := parseCacheWriteRates(inNode.Cache.Write)
			if w5 > 0 || w1 > 0 {
				cacheWrite5mPer1M, cacheWrite1hPer1M = w5, w1
				hasRate = true
			}
		}
		for _, ov := range inNode.Overrides {
			if evalWhenMap(ov.When, ctxEval) {
				overrideApplied = true
				if ov.Price != nil {
					inPricePer1M = *ov.Price
				}
				if ov.Cache != nil {
					if ov.Cache.Read != nil {
						cacheReadPer1M = *ov.Cache.Read
					}
					if len(ov.Cache.Write) > 0 {
						w5, w1 := parseCacheWriteRates(ov.Cache.Write)
						cacheWrite5mPer1M, cacheWrite1hPer1M = w5, w1
					}
				}
			}
		}
	}

	if outNode := doc.Text.Output; outNode != nil {
		if outNode.Price != nil {
			outPricePer1M = *outNode.Price
			hasRate = true
		}
		if outNode.Reasoning != nil {
			reasonPricePer1M = *outNode.Reasoning
			hasRate = true
		}
		for _, ov := range outNode.Overrides {
			if evalWhenMap(ov.When, ctxEval) {
				overrideApplied = true
				if ov.Price != nil {
					outPricePer1M = *ov.Price
				}
				if ov.Reasoning != nil {
					reasonPricePer1M = *ov.Reasoning
				}
			}
		}
	}

	if !hasRate {
		return 0, "", false
	}

	// Calculate exact integer nanodollars for each component: tokens * (pricePer1M * 1e9) / 1e6
	totalNano := mulTokensPer1MNano(uncachedInput, inPricePer1M) +
		mulTokensPer1MNano(usage.CacheReadTokens, cacheReadPer1M) +
		mulTokensPer1MNano(write5m, cacheWrite5mPer1M) +
		mulTokensPer1MNano(write1h, cacheWrite1hPer1M)

	if reasonPricePer1M > 0 && usage.ReasoningTokens > 0 && usage.OutputTokens >= usage.ReasoningTokens {
		nonReasoningOut := usage.OutputTokens - usage.ReasoningTokens
		totalNano += mulTokensPer1MNano(nonReasoningOut, outPricePer1M) +
			mulTokensPer1MNano(usage.ReasoningTokens, reasonPricePer1M)
	} else {
		totalNano += mulTokensPer1MNano(usage.OutputTokens, outPricePer1M)
	}

	// Apply cost.multipliers in basis points.
	appliedFactor := 1.0
	for _, rule := range doc.Multipliers {
		if evalWhenMap(rule.When, ctxEval) {
			if f, ok := parseMultiplierFactor(rule.Factor); ok && f >= 0 {
				appliedFactor *= f
			}
		}
	}
	if appliedFactor != 1.0 {
		factorBP := int64(math.Round(appliedFactor * 10000))
		totalNano = applyBasisPointsNano(totalNano, factorBP)
	}

	snap, _ := json.Marshal(map[string]any{
		"source":              "opencode_cost",
		"input_per_1m":        inPricePer1M,
		"output_per_1m":       outPricePer1M,
		"cache_read_per_1m":   cacheReadPer1M,
		"cache_write_5m_1m":   cacheWrite5mPer1M,
		"cache_write_1h_1m":   cacheWrite1hPer1M,
		"override_applied":    overrideApplied,
		"multiplier_factor":   appliedFactor,
	})
	return totalNano, string(snap), true
}

func parseCacheWriteRates(raw json.RawMessage) (shortTTL, longTTL float64) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, 0
	}
	var scalar float64
	if json.Unmarshal(raw, &scalar) == nil && scalar >= 0 {
		return scalar, scalar
	}
	var m map[string]float64
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return 0, 0
	}
	for _, k := range []string{"5m", "30m", "short", "default"} {
		if v, ok := m[k]; ok && v >= 0 {
			shortTTL = v
			break
		}
	}
	for _, k := range []string{"1h", "12h", "long"} {
		if v, ok := m[k]; ok && v >= 0 {
			longTTL = v
			break
		}
	}
	if shortTTL == 0 {
		for _, v := range m {
			if v > 0 {
				shortTTL = v
				break
			}
		}
	}
	if longTTL == 0 {
		longTTL = shortTTL
	}
	return shortTTL, longTTL
}

func parseMultiplierFactor(raw json.RawMessage) (float64, bool) {
	var scalar float64
	if json.Unmarshal(raw, &scalar) == nil {
		return scalar, true
	}
	var obj map[string]float64
	if json.Unmarshal(raw, &obj) == nil {
		if v, ok := obj["text"]; ok {
			return v, true
		}
		for _, k := range []string{"input", "output", "default"} {
			if v, ok := obj[k]; ok {
				return v, true
			}
		}
	}
	return 1.0, false
}

// mulTokensPer1MNano computes exact rounded nanodollars for (tokens / 1e6) * usdPer1M.
// Since 1 USD = 1e9 nano, (tokens * usdPer1M / 1e6) * 1e9 = tokens * usdPer1M * 1000.
// Using sub-nano factor 1e6 (usdPer1M * 1e9 / 1e6 -> scale 1e3 with milli-nano precision) prevents rounding drift.
func mulTokensPer1MNano(tokens int, usdPer1M float64) int64 {
	if tokens <= 0 || usdPer1M <= 0 || math.IsNaN(usdPer1M) || math.IsInf(usdPer1M, 0) {
		return 0
	}
	// Represent usdPer1M * 1e9 in integer micro-cents scale? Specifically:
	// nano = round(tokens * round(usdPer1M * 1_000_000_000) / 1_000_000)
	rateNanoPer1M := int64(math.Round(usdPer1M * 1_000_000_000))
	num := new(big.Int).Mul(big.NewInt(int64(tokens)), big.NewInt(rateNanoPer1M))
	den := big.NewInt(1_000_000)
	// Half-up rounding
	half := new(big.Int).Div(den, big.NewInt(2))
	num.Add(num, half)
	return num.Div(num, den).Int64()
}

func applyBasisPointsNano(nano int64, bp int64) int64 {
	if nano <= 0 || bp <= 0 {
		return 0
	}
	if bp == 10000 {
		return nano
	}
	num := new(big.Int).Mul(big.NewInt(nano), big.NewInt(bp))
	num.Add(num, big.NewInt(5000))
	return num.Div(num, big.NewInt(10000)).Int64()
}

type multiplierEvalContext struct {
	ContextTokens int
	ServiceTier   string
	Batch         bool
	UTCNow        time.Time
}

func evalWhenMap(when map[string]any, ctx multiplierEvalContext) bool {
	if len(when) == 0 {
		return true
	}
	for k, condRaw := range when {
		switch k {
		case "any":
			arr, ok := condRaw.([]any)
			if !ok || len(arr) == 0 {
				return false
			}
			matched := false
			for _, sub := range arr {
				if subMap, ok := sub.(map[string]any); ok && evalWhenMap(subMap, ctx) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		case "all":
			arr, ok := condRaw.([]any)
			if !ok {
				return false
			}
			for _, sub := range arr {
				subMap, ok := sub.(map[string]any)
				if !ok || !evalWhenMap(subMap, ctx) {
					return false
				}
			}
		case "context":
			if !evalNumericCond(float64(ctx.ContextTokens), condRaw) {
				return false
			}
		case "service_tier":
			if !evalStringCond(ctx.ServiceTier, condRaw) {
				return false
			}
		case "batch":
			if !evalBoolCond(ctx.Batch, condRaw) {
				return false
			}
		case "date":
			if !evalDateCond(ctx.UTCNow.Format("2006-01-02"), condRaw) {
				return false
			}
		case "utc_hours":
			if !evalNumericCond(float64(ctx.UTCNow.Hour()), condRaw) {
				return false
			}
		case "utc_days":
			if !evalUTCDayCond(ctx.UTCNow.Weekday(), condRaw) {
				return false
			}
		}
	}
	return true
}

func evalNumericCond(val float64, condRaw any) bool {
	m, ok := condRaw.(map[string]any)
	if !ok {
		if target, ok := floatValue(condRaw); ok {
			return val == target
		}
		return false
	}
	for op, rhs := range m {
		switch op {
		case "gt":
			if t, ok := floatValue(rhs); !ok || !(val > t) {
				return false
			}
		case "gte":
			if t, ok := floatValue(rhs); !ok || !(val >= t) {
				return false
			}
		case "lt":
			if t, ok := floatValue(rhs); !ok || !(val < t) {
				return false
			}
		case "lte":
			if t, ok := floatValue(rhs); !ok || !(val <= t) {
				return false
			}
		case "equals":
			if t, ok := floatValue(rhs); !ok || val != t {
				return false
			}
		case "in":
			arr, ok := rhs.([]any)
			if !ok {
				return false
			}
			found := false
			for _, item := range arr {
				if t, ok := floatValue(item); ok && val == t {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

func evalStringCond(val string, condRaw any) bool {
	m, ok := condRaw.(map[string]any)
	if !ok {
		s, ok := condRaw.(string)
		return ok && strings.EqualFold(val, strings.TrimSpace(s))
	}
	for op, rhs := range m {
		switch op {
		case "equals":
			s, ok := rhs.(string)
			if !ok || !strings.EqualFold(val, strings.TrimSpace(s)) {
				return false
			}
		case "in":
			arr, ok := rhs.([]any)
			if !ok {
				return false
			}
			found := false
			for _, item := range arr {
				if s, ok := item.(string); ok && strings.EqualFold(val, strings.TrimSpace(s)) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

func evalBoolCond(val bool, condRaw any) bool {
	m, ok := condRaw.(map[string]any)
	if !ok {
		b, ok := condRaw.(bool)
		return ok && val == b
	}
	if b, ok := m["equals"].(bool); ok {
		return val == b
	}
	return false
}

func evalDateCond(utcDate string, condRaw any) bool {
	m, ok := condRaw.(map[string]any)
	if !ok {
		s, ok := condRaw.(string)
		return ok && utcDate == strings.TrimSpace(s)
	}
	for op, rhs := range m {
		s, ok := rhs.(string)
		if !ok {
			return false
		}
		target := strings.TrimSpace(s)
		switch op {
		case "gte":
			if utcDate < target {
				return false
			}
		case "gt":
			if utcDate <= target {
				return false
			}
		case "lte":
			if utcDate > target {
				return false
			}
		case "lt":
			if utcDate >= target {
				return false
			}
		case "equals":
			if utcDate != target {
				return false
			}
		}
	}
	return true
}

func evalUTCDayCond(wd time.Weekday, condRaw any) bool {
	dayAliases := map[string]time.Weekday{
		"0": time.Sunday, "sun": time.Sunday, "sunday": time.Sunday,
		"1": time.Monday, "mon": time.Monday, "monday": time.Monday,
		"2": time.Tuesday, "tue": time.Tuesday, "tuesday": time.Tuesday,
		"3": time.Wednesday, "wed": time.Wednesday, "wednesday": time.Wednesday,
		"4": time.Thursday, "thu": time.Thursday, "thursday": time.Thursday,
		"5": time.Friday, "fri": time.Friday, "friday": time.Friday,
		"6": time.Saturday, "sat": time.Saturday, "saturday": time.Saturday,
	}
	matchDay := func(v any) bool {
		if n, ok := floatValue(v); ok {
			return int(n) == int(wd)
		}
		if s, ok := v.(string); ok {
			d, ok := dayAliases[strings.ToLower(strings.TrimSpace(s))]
			return ok && d == wd
		}
		return false
	}
	if m, ok := condRaw.(map[string]any); ok {
		if arr, ok := m["in"].([]any); ok {
			for _, item := range arr {
				if matchDay(item) {
					return true
				}
			}
			return false
		}
		if eq, ok := m["equals"]; ok {
			return matchDay(eq)
		}
		return false
	}
	return matchDay(condRaw)
}

func floatValue(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}
