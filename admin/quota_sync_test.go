package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func TestRefreshKeyQuotaLatestResetAndScopeCooldown(t *testing.T) {
	setupAdminTestEnv(t)

	rollingReset := time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339)
	weeklyReset := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	monthlyReset := time.Now().UTC().Add(240 * time.Hour).Format(time.RFC3339)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/usage" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-go-valid-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"AuthError","message":"Unauthorized"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"plan":"go-plus",
			"usage":{
				"rolling":{"status":"rate-limited","percent":100,"resetsAt":"` + rollingReset + `"},
				"weekly":{"status":"rate-limited","percent":100,"resetsAt":"` + weeklyReset + `"},
				"monthly":{"status":"ok","percent":65,"resetsAt":"` + monthlyReset + `"}
			}
		}`))
	}))
	defer srv.Close()

	// Point GoBaseURL to test server (GoBaseURL is exempted by AllowPrivateUpstreamHosts="127.0.0.1" in setupAdminTestEnv).
	cfg := getTestConfigWithGoURL(t, srv.URL)
	_ = cfg

	k1, err := store.CreateKey(store.CreateKeyInput{Channel: "go", QuotaScope: "ws-alpha", Value: "sk-go-valid-1"})
	if err != nil {
		t.Fatal(err)
	}
	k2, err := store.CreateKey(store.CreateKeyInput{Channel: "go", QuotaScope: "ws-alpha", Value: "sk-go-sibling-2"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := RefreshKeyQuotaSingleflight(context.Background(), k1.ID)
	if err != nil {
		t.Fatalf("RefreshKeyQuotaSingleflight failed: %v", err)
	}
	if res.Status != "rate-limited" || res.Expired {
		t.Fatalf("unexpected result: %+v", res)
	}

	reloaded1, _ := store.GetKeyByID(k1.ID)
	reloaded2, _ := store.GetKeyByID(k2.ID)
	if reloaded1.RollingPct == nil || *reloaded1.RollingPct != 100 || reloaded1.WeeklyStatus != "rate-limited" {
		t.Fatalf("missing three-window snapshot: %+v", reloaded1)
	}
	// Cooldown MUST take the LATEST blocking window (weekly = +48h > rolling = +20m).
	if reloaded1.CooldownUntil == nil || reloaded1.CooldownUntil.Before(time.Now().UTC().Add(47*time.Hour)) {
		t.Fatalf("expected cooldown >= 47h (weekly latest reset), got %v", reloaded1.CooldownUntil)
	}
	if reloaded2.CooldownUntil == nil {
		t.Fatal("expected sibling key in shared quota_scope cooled together")
	}
}

func TestRefreshKeyQuota401DisablesAnd403EntitlementPreservesKey(t *testing.T) {
	setupAdminTestEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer sk-bad":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"AuthError","message":"Unauthorized"}}`))
		case "Bearer sk-ent":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"EntitlementError","message":"No active Go subscription"}}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"usage":{"rolling":{"status":"ok","percent":10}}}`))
		}
	}))
	defer srv.Close()
	_ = getTestConfigWithGoURL(t, srv.URL)

	kBad, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-bad"})
	kEnt, _ := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "sk-ent"})

	results := SyncGoChannelQuotas(context.Background(), nil)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	reBad, _ := store.GetKeyByID(kBad.ID)
	if reBad.Enabled {
		t.Fatal("401 AuthError key should be disabled automatically")
	}

	reEnt, _ := store.GetKeyByID(kEnt.ID)
	if !reEnt.Enabled || reEnt.CooldownUntil == nil {
		t.Fatalf("403 EntitlementError should cool down key without destroying config, got enabled=%v cooldown=%v", reEnt.Enabled, reEnt.CooldownUntil)
	}
}

func getTestConfigWithGoURL(t *testing.T, goURL string) string {
	t.Helper()
	cfg := config.Get()
	old := cfg.GoBaseURL
	cfg.GoBaseURL = goURL
	t.Cleanup(func() { cfg.GoBaseURL = old })
	return cfg.GoBaseURL
}
