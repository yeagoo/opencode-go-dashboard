package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestOpenCodeCostCalculatorOverridesCacheTTLAndMultipliers(t *testing.T) {
	route := config.ModelRoute{
		ID: "gpt-6.2-astra",
		CostJSON: `{
			"text": {
				"input": {
					"price": 8,
					"cache": {
						"read": 0.4,
						"write": {"30m": 10, "12h": 20}
					},
					"overrides": [
						{
							"when": {"context": {"gt": 272000}},
							"price": 16,
							"cache": {"read": 0.8, "write": {"30m": 20, "12h": 40}}
						}
					]
				},
				"output": {
					"price": 40,
					"overrides": [
						{"when": {"context": {"gt": 272000}}, "price": 60}
					]
				}
			},
			"multipliers": [
				{"when": {"service_tier": {"equals": "priority"}}, "factor": {"text": 2}},
				{"when": {"utc_days": {"in": ["sat", "sun"]}, "utc_hours": {"gte": 0, "lt": 8}}, "factor": {"text": 0.5}},
				{"when": {"batch": {"equals": true}}, "factor": {"text": 0.5}}
			]
		}`,
	}

	// 1. Base tier (< 272k context), Saturday 03:00 UTC + priority (2 * 0.5 = 1.0)
	// Input 100k * $8/1M = $0.80, CacheRead 50k * $0.4/1M = $0.02, Write30m 20k * $10/1M = $0.20, Write12h 10k * $20/1M = $0.20, Output 10k * $40/1M = $0.40
	// Total = $1.62 = 1_620_000_000 nano
	sat3am := time.Date(2026, time.December, 5, 3, 0, 0, 0, time.UTC) // 2026-12-05 is Saturday
	usage1 := &usageAccounting{
		InputTokens:        100_000,
		CacheReadTokens:    50_000,
		CacheWrite5mTokens: 20_000,
		CacheWrite1hTokens: 10_000,
		OutputTokens:       10_000,
	}
	res1 := computeBilling(route, usage1, costRequestMeta{ServiceTier: "priority"}, 1.0, sat3am)
	if res1.BillingMode != store.BillingModeEstimated {
		t.Fatalf("mode = %q, want estimated", res1.BillingMode)
	}
	if res1.ListCostNano != 1_620_000_000 {
		t.Fatalf("ListCostNano = %d, want 1620000000 ($1.62)", res1.ListCostNano)
	}

	// 2. Context > 272k override triggered (300k input + 0 cache) + Monday 12:00 UTC + priority (factor 2.0)
	// Base override: 300k * $16/1M = $4.80 + Output 10k * $60/1M = $0.60 => $5.40 * 2.0 = $10.80 = 10_800_000_000 nano
	monNoon := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	usage2 := &usageAccounting{
		InputTokens:  300_000,
		OutputTokens: 10_000,
	}
	res2 := computeBilling(route, usage2, costRequestMeta{ServiceTier: "priority"}, 1.0, monNoon)
	if res2.ListCostNano != 10_800_000_000 {
		t.Fatalf("override+priority ListCostNano = %d, want 10800000000 ($10.80)", res2.ListCostNano)
	}

	// 3. Upstream authoritative usage.cost overrides estimated billing mode
	rawCost := 0.0425
	usage3 := &usageAccounting{
		InputTokens:        1_000,
		OutputTokens:       500,
		UpstreamCostUSD:    &rawCost,
		UpstreamCostSource: "usage.cost",
	}
	res3 := computeBilling(route, usage3, costRequestMeta{}, 1.0, monNoon)
	if res3.BillingMode != store.BillingModeUpstream || res3.BillingSource != "usage.cost" {
		t.Fatalf("expected upstream billing mode/source, got (%q, %q)", res3.BillingMode, res3.BillingSource)
	}
	if res3.ActualCostNano != 42_500_000 {
		t.Fatalf("ActualCostNano = %d, want 42500000 ($0.0425)", res3.ActualCostNano)
	}

	// 4. Parse cache_creation breakdown (5m vs 1h) + usage.opencode.cost
	rawUsageMap := map[string]any{
		"input_tokens":               1000,
		"output_tokens":              200,
		"cache_read_input_tokens":    500,
		"cache_creation_input_tokens": 300,
		"cache_creation": map[string]any{
			"ephemeral_5m_input_tokens": 100,
			"ephemeral_1h_input_tokens": 200,
		},
		"cost": json.Number("0.015"),
	}
	parsed := usageFromRawMap(rawUsageMap, config.ProtocolMessages)
	if parsed == nil || parsed.CacheWrite5mTokens != 100 || parsed.CacheWrite1hTokens != 200 {
		t.Fatalf("expected 5m=100, 1h=200 cache writes, got %#v", parsed)
	}
	if parsed.UpstreamCostUSD == nil || *parsed.UpstreamCostUSD != 0.015 {
		t.Fatalf("expected UpstreamCostUSD=0.015, got %#v", parsed.UpstreamCostUSD)
	}
}
