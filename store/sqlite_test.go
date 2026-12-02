package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

func TestStoreWALEncryptionTokensConcurrencyAndRetention(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gateway.db")
	config.ResetForTest(&config.Config{
		DBPath:             dbPath,
		AdminPassword:      "strong-test-password",
		JWTSecret:          "0123456789abcdef0123456789abcdef",
		UsageRetentionDays: 30,
		UsageMaxRows:       5,
		UsageLogQueueSize:  64,
	})
	defer config.ResetForTest(nil)

	if err := Init(); err != nil {
		t.Fatalf("store.Init failed: %v", err)
	}
	defer func() { _ = Close() }()

	if err := CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady failed: %v", err)
	}

	var mode string
	if err := getReadDB().QueryRow(`PRAGMA journal_mode;`).Scan(&mode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	// Keys: encrypted on disk, same plaintext allowed across different channels, blocked within same channel.
	secret := "sk-upstream-super-secret-value-12345"
	kGo, err := CreateKey(CreateKeyInput{Channel: "go", QuotaScope: "ws-1", Value: secret, Label: "go-1"})
	if err != nil {
		t.Fatalf("CreateKey go failed: %v", err)
	}
	if kGo.Value != secret {
		t.Fatalf("expected decrypted Value in memory")
	}
	if _, err := CreateKey(CreateKeyInput{Channel: "ollama", QuotaScope: "ws-1", Value: secret, Label: "ollama-1"}); err != nil {
		t.Fatalf("expected same secret allowed across channels: %v", err)
	}
	if _, err := CreateKey(CreateKeyInput{Channel: "zen", Value: secret}); err == nil {
		t.Fatalf("expected removed zen channel rejected")
	}
	if _, err := CreateKey(CreateKeyInput{Channel: "go", Value: secret}); err == nil {
		t.Fatalf("expected duplicate secret rejected within same channel")
	}

	var rawCipher string
	if err := getReadDB().QueryRow(`SELECT value_ciphertext FROM keys WHERE id = ?`, kGo.ID).Scan(&rawCipher); err != nil {
		t.Fatalf("read ciphertext failed: %v", err)
	}
	if rawCipher == secret {
		t.Fatalf("ciphertext matches plaintext!")
	}

	// Reloading config snapshot must NOT wipe live runtime cooldowns.
	until := time.Now().UTC().Add(5 * time.Minute)
	SetKeyFailure(kGo.ID, 3, &until)
	if _, err := UpdateKey(kGo.ID, UpdateKeyInput{Label: ptrStr("go-1-renamed")}); err != nil {
		t.Fatalf("UpdateKey failed: %v", err)
	}
	reloaded, err := GetKeyByID(kGo.ID)
	if err != nil {
		t.Fatalf("GetKeyByID failed: %v", err)
	}
	if reloaded.CooldownUntil == nil || reloaded.FailCount != 3 || reloaded.Label != "go-1-renamed" {
		t.Fatalf("runtime state clobbered by config reload: %+v", reloaded)
	}

	// Tokens: plaintext NOT stored in DB; TryReserveRequest is strictly atomic under concurrency.
	tok, rawTok, err := CreateToken(CreateTokenInput{
		Name:        "capped",
		MaxRequests: 3,
	})
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	var hmacCol string
	if err := getReadDB().QueryRow(`SELECT token_hmac FROM tokens WHERE id = ?`, tok.ID).Scan(&hmacCol); err != nil {
		t.Fatalf("read token_hmac failed: %v", err)
	}
	if hmacCol == rawTok || len(hmacCol) != 64 {
		t.Fatalf("expected 64-char HMAC in DB, got %q", hmacCol)
	}
	if found := FindTokenByRaw(rawTok); found == nil || found.ID != tok.ID {
		t.Fatalf("FindTokenByRaw failed for valid token")
	}

	var granted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, rErr := TryReserveRequest(tok.ID)
			if rErr != nil {
				t.Errorf("TryReserveRequest error: %v", rErr)
				return
			}
			if ok {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := granted.Load(); got != 3 {
		t.Fatalf("concurrent TryReserveRequest granted %d slots, want exact 3", got)
	}

	// Async usage flush + max_rows retention prune.
	cost := int64(2_500_000)
	for i := 0; i < 8; i++ {
		RecordUsageAsync(UsageLog{
			RequestID:      fmt.Sprintf("req-%d", i),
			TokenID:        tok.ID,
			TokenName:      tok.Name,
			FinalChannel:   "go",
			FinalKeyID:     kGo.ID,
			Model:          "glm-5.3",
			StatusCode:     200,
			ActualCostNano: &cost,
		}, []RequestAttempt{{
			AttemptNo:     1,
			Channel:       "go",
			KeyID:         kGo.ID,
			StatusCode:    200,
			OutcomeStatus: OutcomeSuccess,
		}})
	}
	FlushUsageLogs(context.Background())

	aggs, err := GetTokenUsageAggregates(context.Background(), []uint{tok.ID}, nil)
	if err != nil {
		t.Fatalf("GetTokenUsageAggregates failed: %v", err)
	}
	if gotSpend := aggs[tok.ID].ActualCostNano; gotSpend != 8*cost {
		t.Fatalf("aggregate spend = %d, want %d", gotSpend, 8*cost)
	}
	if deleted, err := PruneUsageLogs(context.Background()); err != nil || deleted != 3 {
		t.Fatalf("PruneUsageLogs deleted=%d err=%v, want deleted=3", deleted, err)
	}
}

func TestArchiveLegacyUnversionedDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// Simulate an unversioned v1 DB file with an old table.
	pdb, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	if _, err := pdb.Exec(`CREATE TABLE keys (id INTEGER PRIMARY KEY, value TEXT); INSERT INTO keys(value) VALUES ('old');`); err != nil {
		t.Fatalf("seed legacy table: %v", err)
	}
	_ = pdb.Close()

	if err := InitForTest(dbPath); err != nil {
		t.Fatalf("InitForTest on legacy DB failed: %v", err)
	}
	defer func() { _ = Close() }()

	matches, err := filepath.Glob(filepath.Join(dir, "legacy.db.v1-*.bak"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected legacy archive backup, got matches=%v err=%v", matches, err)
	}

	fi, err := os.Stat(dbPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file permissions on new DB, err=%v mode=%v", err, fi.Mode().Perm())
	}
}

func ptrStr(s string) *string { return &s }

func TestDurableCriticalUsagePersistenceAndRetry(t *testing.T) {
	config.ResetForTest(&config.Config{
		UsageRetentionDays: 30,
		UsageMaxRows:       1000,
		UsageLogQueueSize:  8,
	})
	defer config.ResetForTest(nil)
	if err := InitForTest(""); err != nil {
		t.Fatalf("InitForTest failed: %v", err)
	}
	defer func() { _ = Close() }()

	// 1. Simulate full queue by swapping usageCh with a full 1-slot channel without flusher draining it.
	usageWorkerMu.Lock()
	origCh := usageCh
	fullCh := make(chan usageQueueMsg, 1)
	fullCh <- usageQueueMsg{}
	usageCh = fullCh
	usageWorkerMu.Unlock()
	defer func() {
		usageWorkerMu.Lock()
		usageCh = origCh
		usageWorkerMu.Unlock()
	}()

	// Non-critical log drops when queue full.
	RecordUsageAsync(UsageLog{RequestID: "non-crit-drop", FinalChannel: "go", Model: "m1", StatusCode: 200, OutcomeStatus: OutcomeSuccess}, nil)
	if DroppedUsageLogs() != 1 {
		t.Fatalf("expected non-critical queue overflow to increment droppedLogs=1, got %d", DroppedUsageLogs())
	}

	// Critical unknown-outcome / billable record MUST persist synchronously instead of dropping!
	cost := int64(420_000)
	RecordUsageAsync(UsageLog{
		RequestID:      "crit-unknown-1",
		FinalChannel:   "go",
		Model:          "m1",
		StatusCode:     504,
		OutcomeStatus:  OutcomeUnknown,
		ActualCostNano: &cost,
	}, nil)
	if DroppedUsageLogs() != 1 {
		t.Fatalf("critical record must NOT drop on full queue (dropped=%d)", DroppedUsageLogs())
	}
	var gotStatus string
	if err := getReadDB().QueryRow(`SELECT outcome_status FROM usage_logs WHERE request_id = 'crit-unknown-1'`).Scan(&gotStatus); err != nil || gotStatus != OutcomeUnknown {
		t.Fatalf("expected critical record persisted synchronously, status=%q err=%v", gotStatus, err)
	}

	// 2. Restore original flusher channel and test batch retry recovery + poisoned-row isolation.
	usageWorkerMu.Lock()
	usageCh = origCh
	usageWorkerMu.Unlock()

	var attempts atomic.Int32
	origFn := insertUsageBatchFn
	insertUsageBatchFn = func(items []usageQueueMsg) error {
		n := attempts.Add(1)
		if n < 3 {
			return fmt.Errorf("transient sqlite busy #%d", n)
		}
		return origFn(items)
	}
	defer func() { insertUsageBatchFn = origFn }()

	flushUsageBatch([]usageQueueMsg{{entry: normalizeUsageLog(UsageLog{
		RequestID:      "retry-ok-1",
		FinalChannel:   "go",
		Model:          "m1",
		StatusCode:     200,
		OutcomeStatus:  OutcomeSuccess,
		ActualCostNano: &cost,
	})}})
	if attempts.Load() != 3 || UsagePersistFailures() != 0 {
		t.Fatalf("expected transient batch recovery on 3rd attempt cleanly, attempts=%d fails=%d", attempts.Load(), UsagePersistFailures())
	}

	// 3. Consecutive permanent failures trigger CheckReady failure.
	insertUsageBatchFn = func(items []usageQueueMsg) error {
		return fmt.Errorf("disk full")
	}
	for i := 0; i < 3; i++ {
		flushUsageBatch([]usageQueueMsg{{entry: normalizeUsageLog(UsageLog{
			RequestID:     fmt.Sprintf("perm-fail-%d", i),
			FinalChannel:  "go",
			Model:         "m1",
			StatusCode:    500,
			OutcomeStatus: OutcomeError,
		})}})
	}
	if err := CheckReady(context.Background()); err == nil {
		t.Fatalf("expected CheckReady to fail after >=3 consecutive persist failures")
	}
}

func TestModelRouteFromRowPrunesStaleTargetsAndMigrationV3PurgesZenOnly(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "migrate-v3.db")
	config.ResetForTest(&config.Config{
		DBPath:        dbPath,
		AdminPassword: "strong-test-password",
		JWTSecret:     "0123456789abcdef0123456789abcdef",
	})
	defer config.ResetForTest(nil)

	if err := Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = Close() }()

	// Simulate an upgraded DB where migration v2 left customized status=0 zen-only rows behind.
	now := time.Now().UTC()
	if _, err := getWriteDB().Exec(`DELETE FROM schema_migrations WHERE version = 3`); err != nil {
		t.Fatalf("reset v3 migration marker: %v", err)
	}
	if _, err := getWriteDB().Exec(`
		INSERT INTO model_routes (id, name, model_type, primary_channel, channels_json, targets_json, status, is_customized, customized_fields_json, created_at, updated_at)
		VALUES
		('bge-m3', 'BGE M3', 'embedding', 'zen', '["zen"]', '{"zen":{"real_model":"bge-m3","protocol":"embeddings","group":"zen"}}', 0, 1, '["status"]', ?, ?),
		('deepseek-v4.1-flash', 'deepseek-v4.1-flash', 'chat', 'go', '["go"]', '{"go":{"real_model":"deepseek-v4.1-flash","protocol":"chat","group":"go"},"ollama":{"real_model":"deepseek-v4.1-flash","protocol":"chat","group":"ollama"}}', 1, 1, '["upstreams"]', ?, ?)
	`, now, now, now, now); err != nil {
		t.Fatalf("seed rows: %v", err)
	}

	if err := runMigrations(getWriteDB()); err != nil {
		t.Fatalf("runMigrations: %v", err)
	}

	if _, err := GetModelRouteByID("bge-m3"); err != ErrNotFound {
		t.Fatalf("expected zen-only route bge-m3 purged by v3 migration, got err=%v", err)
	}
	row, err := GetModelRouteByID("deepseek-v4.1-flash")
	if err != nil {
		t.Fatalf("get deepseek-v4.1-flash: %v", err)
	}
	route := ModelRouteFromRow(*row)
	if err := config.ValidateModelRoute(route); err != nil {
		t.Fatalf("expected ModelRouteFromRow to produce valid route without stale ollama group, got: %v", err)
	}
	if _, hasOllama := route.Targets[config.UpstreamOllama]; hasOllama {
		t.Fatalf("expected stale ollama target pruned on load, got %+v", route.Targets)
	}
}
