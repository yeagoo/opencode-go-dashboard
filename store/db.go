package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
)

var (
	ErrNotFound     = errors.New("record not found")
	ErrDuplicateKey = errors.New("credential already exists in this channel")
)

var (
	dbMu          sync.RWMutex
	writeDB       *sql.DB
	readDB        *sql.DB
	activeDBPath  string
	isMemoryStore bool
	retentionStop chan struct{}
	retentionDone chan struct{}
)

// DBStats reports storage health and usage log retention metrics.
type DBStats struct {
	Path                string `json:"path"`
	SchemaVersion       int    `json:"schema_version"`
	DBSizeBytes         int64  `json:"db_size_bytes"`
	WALSizeBytes        int64  `json:"wal_size_bytes"`
	UsageLogRows        int64  `json:"usage_log_rows"`
	DroppedUsageLogs    int64  `json:"dropped_usage_logs"`
	PersistFailureCount int64  `json:"persist_failure_count"`
	LastPersistError    string `json:"last_persist_error,omitempty"`
	QueuedUsageLogs     int    `json:"queued_usage_logs"`
	RetentionDays       int    `json:"retention_days"`
	UsageMaxRows        int    `json:"usage_max_rows"`
}

// Init opens the standard SQLite WAL database, initializes security/crypto material
// if needed, runs versioned v2 migrations, loads the immutable config snapshot
// and runtime state, and starts background log/retention workers.
func Init() error {
	cfg := config.Get()
	if !security.IsInitialized() {
		res, err := security.Init(cfg.DataEncryptionKey, cfg.TokenPepper, cfg.JWTSecret)
		if err != nil {
			return fmt.Errorf("init credential security: %w", err)
		}
		if res.DerivedEncKeyFromJWT || res.DerivedPepperFromJWT {
			log.Printf("warn: DATA_ENCRYPTION_KEY / TOKEN_PEPPER not explicitly set; deriving domain-separated keys from JWT_SECRET")
		}
	}
	return openStore(cfg.DBPath, false)
}

// InitForTest opens a clean SQLite database (file path or ":memory:") for unit tests.
func InitForTest(dbPath string) error {
	_ = Close()
	if !security.IsInitialized() {
		if _, err := security.Init(
			strings.Repeat("ab", 32),
			"test-token-pepper-0123456789abcdef",
			"test-jwt-secret-must-be-at-least-32-chars",
		); err != nil {
			return err
		}
	}
	if strings.TrimSpace(dbPath) == "" {
		dbPath = ":memory:"
	}
	return openStore(dbPath, true)
}

func openStore(dbPath string, testMode bool) error {
	path := strings.TrimSpace(dbPath)
	mem := path == "" || path == ":memory:" || strings.Contains(path, "mode=memory")

	if !mem {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create db dir: %w", err)
			}
		}
		if err := archiveLegacyUnversionedDB(path); err != nil {
			return fmt.Errorf("archive legacy db: %w", err)
		}
	}

	var writeDSN, readDSN string
	if mem {
		// Unique shared cache per memory init so sequential/isolated tests never collide on residual tables.
		name := fmt.Sprintf("file:mem_%d?mode=memory&cache=shared", time.Now().UnixNano())
		writeDSN = name + "&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)"
		readDSN = writeDSN
	} else {
		writeDSN = path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)&_txlock=immediate"
		readDSN = path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)"
	}

	wdb, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return fmt.Errorf("open sqlite write handle: %w", err)
	}
	wdb.SetMaxOpenConns(1)
	wdb.SetMaxIdleConns(1)
	wdb.SetConnMaxLifetime(0)

	if err := applyPragmas(wdb, mem); err != nil {
		_ = wdb.Close()
		return err
	}
	if err := runMigrations(wdb); err != nil {
		_ = wdb.Close()
		return err
	}

	rdb := wdb
	if !mem {
		rdb, err = sql.Open("sqlite", readDSN)
		if err != nil {
			_ = wdb.Close()
			return fmt.Errorf("open sqlite read handle: %w", err)
		}
		rdb.SetMaxOpenConns(8)
		rdb.SetMaxIdleConns(4)
		rdb.SetConnMaxLifetime(30 * time.Minute)
		if err := applyPragmas(rdb, false); err != nil {
			_ = rdb.Close()
			_ = wdb.Close()
			return err
		}
	}

	if !mem {
		for _, target := range []string{path, path + "-wal", path + "-shm"} {
			if err := os.Chmod(target, 0o600); err != nil && !os.IsNotExist(err) {
				log.Printf("warn: failed to set permissions on %s: %v", target, err)
			}
		}
	}

	dbMu.Lock()
	writeDB = wdb
	readDB = rdb
	activeDBPath = path
	isMemoryStore = mem
	dbMu.Unlock()

	if err := InitCacheAndRuntime(); err != nil {
		_ = Close()
		return fmt.Errorf("init snapshot cache: %w", err)
	}

	startUsageWorker(config.Get().UsageLogQueueSize)
	if !testMode {
		startRetentionWorker()
	}
	return nil
}

func applyPragmas(db *sql.DB, mem bool) error {
	stmts := []string{
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA temp_store = MEMORY;`,
		`PRAGMA synchronous = NORMAL;`,
	}
	if !mem {
		stmts = append([]string{`PRAGMA journal_mode = WAL;`}, stmts...)
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("apply sqlite %q: %w", s, err)
		}
	}
	return nil
}

// archiveLegacyUnversionedDB moves aside a pre-v2 GORM SQLite database when
// schema_migrations is absent so v2 starts cleanly without manual intervention.
func archiveLegacyUnversionedDB(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		return nil
	}
	probeDSN := path + "?_pragma=busy_timeout(2000)"
	pdb, err := sql.Open("sqlite", probeDSN)
	if err != nil {
		return err
	}
	var count int
	err = pdb.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&count)
	var totalTables int
	_ = pdb.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&totalTables)
	_ = pdb.Close()
	if err != nil || count > 0 || totalTables == 0 {
		return nil
	}

	ts := time.Now().UTC().Format("20060102T150405Z")
	backup := fmt.Sprintf("%s.v1-%s.bak", path, ts)
	if err := os.Rename(path, backup); err != nil {
		return fmt.Errorf("rename legacy db to %s: %w", backup, err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			_ = os.Rename(path+suffix, backup+suffix)
		}
	}
	log.Printf("info: archived legacy v1 database without schema_migrations to %s before initializing v2 schema", backup)
	return nil
}

// Close flushes async usage logs, stops retention background jobs, and closes SQLite handles.
func Close() error {
	stopRetentionWorker()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	FlushUsageLogs(ctx)
	stopUsageWorker()

	dbMu.Lock()
	w := writeDB
	r := readDB
	writeDB = nil
	readDB = nil
	activeDBPath = ""
	isMemoryStore = false
	dbMu.Unlock()

	var errs []error
	if r != nil && r != w {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if w != nil {
		if err := w.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func getWriteDB() *sql.DB {
	dbMu.RLock()
	db := writeDB
	dbMu.RUnlock()
	if db == nil {
		panic("store.Init() not called")
	}
	return db
}

func getWriteDBErr() (*sql.DB, error) {
	dbMu.RLock()
	db := writeDB
	dbMu.RUnlock()
	if db == nil {
		return nil, errors.New("database is closed or not initialized")
	}
	return db, nil
}

func getReadDB() *sql.DB {
	dbMu.RLock()
	db := readDB
	dbMu.RUnlock()
	if db == nil {
		panic("store.Init() not called")
	}
	return db
}

// CheckReady verifies SQLite connectivity, schema migration state, and writable storage dir.
func CheckReady(ctx context.Context) error {
	dbMu.RLock()
	w := writeDB
	r := readDB
	path := activeDBPath
	mem := isMemoryStore
	dbMu.RUnlock()

	if w == nil || r == nil {
		return errors.New("database is not initialized")
	}
	if err := r.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite read ping failed: %w", err)
	}
	var ver int
	if err := r.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&ver); err != nil || ver < 1 {
		return fmt.Errorf("schema_migrations check failed (version=%d, err=%v)", ver, err)
	}
	if _, err := w.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS _readyz_probe (x INTEGER);`); err != nil {
		return fmt.Errorf("sqlite write probe failed: %w", err)
	}
	if fails := ConsecutiveUsagePersistFailures(); fails >= 3 {
		return fmt.Errorf("usage log persistence failing (%d consecutive errors): %s", fails, LastUsagePersistError())
	}
	if !mem && path != "" {
		dir := filepath.Dir(path)
		if dir == "" {
			dir = "."
		}
		f, err := os.CreateTemp(dir, ".readyz-*")
		if err != nil {
			return fmt.Errorf("storage dir %q not writable: %w", dir, err)
		}
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	return nil
}

// Stats returns DB file size, row counts, and usage logger health for admin observability.
func Stats(ctx context.Context) DBStats {
	cfg := config.Get()
	dbMu.RLock()
	r := readDB
	path := activeDBPath
	mem := isMemoryStore
	dbMu.RUnlock()

	st := DBStats{
		Path:                path,
		DroppedUsageLogs:    DroppedUsageLogs(),
		PersistFailureCount: UsagePersistFailures(),
		LastPersistError:    LastUsagePersistError(),
		QueuedUsageLogs:     QueuedUsageLogs(),
		RetentionDays:       cfg.UsageRetentionDays,
		UsageMaxRows:        cfg.UsageMaxRows,
	}
	if r != nil {
		_ = r.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&st.SchemaVersion)
		_ = r.QueryRowContext(ctx, `SELECT count(*) FROM usage_logs`).Scan(&st.UsageLogRows)
	}
	if !mem && path != "" {
		if fi, err := os.Stat(path); err == nil {
			st.DBSizeBytes = fi.Size()
		}
		if fi, err := os.Stat(path + "-wal"); err == nil {
			st.WALSizeBytes = fi.Size()
		}
	}
	return st
}

func startRetentionWorker() {
	stopRetentionWorker()
	dbMu.Lock()
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	retentionStop = stopCh
	retentionDone = doneCh
	dbMu.Unlock()

	go func() {
		defer close(doneCh)
		// Run an initial light prune shortly after startup, then hourly.
		select {
		case <-time.After(1 * time.Minute):
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_, _ = PruneUsageLogs(ctx)
			cancel()
		case <-stopCh:
			return
		}
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				deleted, err := PruneUsageLogs(ctx)
				cancel()
				if err != nil {
					log.Printf("warn: usage log retention prune failed: %v", err)
				} else if deleted > 0 {
					log.Printf("info: pruned %d expired usage_logs rows", deleted)
				}
			case <-stopCh:
				return
			}
		}
	}()
}

func stopRetentionWorker() {
	dbMu.Lock()
	stopCh := retentionStop
	doneCh := retentionDone
	retentionStop = nil
	retentionDone = nil
	dbMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}
