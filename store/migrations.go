package store

import (
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	stmts   []string
}

var schemaMigrations = []migration{
	{
		version: 1,
		name:    "v2_initial_schema",
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS schema_migrations (
				version    INTEGER PRIMARY KEY,
				name       TEXT NOT NULL,
				applied_at DATETIME NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS keys (
				id                  INTEGER PRIMARY KEY AUTOINCREMENT,
				channel             TEXT NOT NULL CHECK (channel IN ('go', 'ollama')),
				key_group           TEXT NOT NULL DEFAULT '',
				quota_scope         TEXT NOT NULL DEFAULT '',
				value_ciphertext    TEXT NOT NULL,
				value_hash          TEXT NOT NULL,
				value_preview       TEXT NOT NULL DEFAULT '',
				label               TEXT NOT NULL DEFAULT '',
				enabled             INTEGER NOT NULL DEFAULT 1,
				weight              INTEGER NOT NULL DEFAULT 1,
				proxy_url           TEXT NOT NULL DEFAULT '',
				plan_tier           TEXT NOT NULL DEFAULT '',
				rolling_pct         REAL,
				rolling_status      TEXT NOT NULL DEFAULT '',
				rolling_reset_at    DATETIME,
				weekly_pct          REAL,
				weekly_status       TEXT NOT NULL DEFAULT '',
				weekly_reset_at     DATETIME,
				monthly_pct         REAL,
				monthly_status      TEXT NOT NULL DEFAULT '',
				monthly_reset_at    DATETIME,
				quota_snapshot_json TEXT NOT NULL DEFAULT '',
				quota_checked_at    DATETIME,
				quota_error         TEXT NOT NULL DEFAULT '',
				fail_count          INTEGER NOT NULL DEFAULT 0,
				cooldown_until      DATETIME,
				last_used_at        DATETIME,
				usage_count         INTEGER NOT NULL DEFAULT 0,
				created_at          DATETIME NOT NULL,
				updated_at          DATETIME NOT NULL,
				UNIQUE(channel, value_hash)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_keys_channel_enabled ON keys(channel, enabled);`,
			`CREATE INDEX IF NOT EXISTS idx_keys_quota_scope ON keys(quota_scope);`,
			`CREATE TABLE IF NOT EXISTS tokens (
				id                    INTEGER PRIMARY KEY AUTOINCREMENT,
				token_hmac            TEXT NOT NULL UNIQUE,
				token_preview         TEXT NOT NULL DEFAULT '',
				name                  TEXT NOT NULL DEFAULT '',
				description           TEXT NOT NULL DEFAULT '',
				enabled               INTEGER NOT NULL DEFAULT 1,
				allowed_channels_json TEXT NOT NULL DEFAULT '[]',
				allowed_models_json   TEXT NOT NULL DEFAULT '[]',
				allow_payg_fallback   INTEGER NOT NULL DEFAULT 0,
				daily_cost_limit_nano INTEGER,
				rate_limit_rpm        INTEGER NOT NULL DEFAULT 0,
				max_requests          INTEGER NOT NULL DEFAULT 0,
				requests_used         INTEGER NOT NULL DEFAULT 0,
				group_multiplier_bp   INTEGER,
				expires_at            DATETIME,
				created_at            DATETIME NOT NULL,
				updated_at            DATETIME NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_tokens_enabled ON tokens(enabled);`,
			`CREATE TABLE IF NOT EXISTS model_routes (
				id                     TEXT PRIMARY KEY,
				name                   TEXT NOT NULL,
				canonical_id           TEXT NOT NULL DEFAULT '',
				model_type             TEXT NOT NULL DEFAULT 'chat',
				primary_channel        TEXT NOT NULL DEFAULT 'go',
				channels_json          TEXT NOT NULL DEFAULT '[]',
				targets_json           TEXT NOT NULL DEFAULT '{}',
				capabilities_json      TEXT NOT NULL DEFAULT '{}',
				cost_json              TEXT NOT NULL DEFAULT '{}',
				modalities_json        TEXT NOT NULL DEFAULT '{}',
				go_limits_json         TEXT NOT NULL DEFAULT '{}',
				raw_metadata_json      TEXT NOT NULL DEFAULT '',
				tags_json              TEXT NOT NULL DEFAULT '[]',
				description            TEXT NOT NULL DEFAULT '',
				knowledge_cutoff       TEXT NOT NULL DEFAULT '',
				context_len            INTEGER NOT NULL DEFAULT 0,
				input_limit            INTEGER NOT NULL DEFAULT 0,
				output_limit           INTEGER NOT NULL DEFAULT 0,
				status                 INTEGER NOT NULL DEFAULT 1,
				priority               INTEGER NOT NULL DEFAULT 0,
				is_customized          INTEGER NOT NULL DEFAULT 0,
				customized_fields_json TEXT NOT NULL DEFAULT '[]',
				last_synced_at         DATETIME,
				created_at             DATETIME NOT NULL,
				updated_at             DATETIME NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_model_routes_type_status ON model_routes(model_type, status);`,
			`CREATE TABLE IF NOT EXISTS model_mappings (
				source_model TEXT PRIMARY KEY,
				target_model TEXT NOT NULL,
				created_at   DATETIME NOT NULL,
				updated_at   DATETIME NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS usage_logs (
				id                    INTEGER PRIMARY KEY AUTOINCREMENT,
				request_id            TEXT NOT NULL UNIQUE,
				token_id              INTEGER NOT NULL DEFAULT 0,
				token_name            TEXT NOT NULL DEFAULT '',
				final_channel         TEXT NOT NULL DEFAULT '',
				key_group             TEXT NOT NULL DEFAULT '',
				final_key_id          INTEGER NOT NULL DEFAULT 0,
				session_id_hash       TEXT NOT NULL DEFAULT '',
				model                 TEXT NOT NULL DEFAULT '',
				upstream_model        TEXT NOT NULL DEFAULT '',
				inbound_protocol      TEXT NOT NULL DEFAULT '',
				upstream_protocol     TEXT NOT NULL DEFAULT '',
				ip_address            TEXT NOT NULL DEFAULT '',
				status_code           INTEGER NOT NULL DEFAULT 0,
				outcome_status        TEXT NOT NULL DEFAULT 'unknown',
				attempt_count         INTEGER NOT NULL DEFAULT 1,
				duration_ms           INTEGER NOT NULL DEFAULT 0,
				first_response_ms     INTEGER NOT NULL DEFAULT 0,
				ttft_ms               INTEGER NOT NULL DEFAULT 0,
				stream                INTEGER NOT NULL DEFAULT 0,
				input_tokens          INTEGER NOT NULL DEFAULT 0,
				output_tokens         INTEGER NOT NULL DEFAULT 0,
				reasoning_tokens      INTEGER NOT NULL DEFAULT 0,
				cache_read_tokens     INTEGER NOT NULL DEFAULT 0,
				cache_write_5m_tokens INTEGER NOT NULL DEFAULT 0,
				cache_write_1h_tokens INTEGER NOT NULL DEFAULT 0,
				total_tokens          INTEGER NOT NULL DEFAULT 0,
				billing_mode          TEXT NOT NULL DEFAULT 'unknown',
				billing_source        TEXT NOT NULL DEFAULT '',
				list_cost_nano        INTEGER,
				actual_cost_nano      INTEGER,
				allowance_cost_nano   INTEGER,
				group_multiplier_bp   INTEGER NOT NULL DEFAULT 10000,
				price_snapshot_json   TEXT NOT NULL DEFAULT '',
				error_type            TEXT NOT NULL DEFAULT '',
				error_detail          TEXT NOT NULL DEFAULT '',
				created_at            DATETIME NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_usage_logs_created_at ON usage_logs(created_at DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_usage_logs_token_created ON usage_logs(token_id, created_at DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_usage_logs_key_created ON usage_logs(final_key_id, created_at DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_usage_logs_channel_outcome ON usage_logs(final_channel, outcome_status);`,
			`CREATE INDEX IF NOT EXISTS idx_usage_logs_session_hash ON usage_logs(session_id_hash);`,
			`CREATE TABLE IF NOT EXISTS request_attempts (
				id                INTEGER PRIMARY KEY AUTOINCREMENT,
				request_id        TEXT NOT NULL,
				attempt_no        INTEGER NOT NULL,
				channel           TEXT NOT NULL DEFAULT '',
				key_id            INTEGER NOT NULL DEFAULT 0,
				upstream_protocol TEXT NOT NULL DEFAULT '',
				status_code       INTEGER NOT NULL DEFAULT 0,
				outcome_status    TEXT NOT NULL DEFAULT 'unknown',
				duration_ms       INTEGER NOT NULL DEFAULT 0,
				error_type        TEXT NOT NULL DEFAULT '',
				error_detail      TEXT NOT NULL DEFAULT '',
				created_at        DATETIME NOT NULL,
				FOREIGN KEY (request_id) REFERENCES usage_logs(request_id) ON DELETE CASCADE
			);`,
			`CREATE INDEX IF NOT EXISTS idx_request_attempts_req_id ON request_attempts(request_id, attempt_no);`,
			`CREATE TABLE IF NOT EXISTS sync_state (
				source       TEXT PRIMARY KEY,
				last_sync_at DATETIME,
				last_status  TEXT NOT NULL DEFAULT '',
				last_error   TEXT NOT NULL DEFAULT '',
				model_count  INTEGER NOT NULL DEFAULT 0,
				etag         TEXT NOT NULL DEFAULT ''
			);`,
		},
	},
	{
		version: 2,
		name:    "remove_zen_channel",
		stmts: []string{
			`DELETE FROM keys WHERE channel = 'zen';`,
			`DELETE FROM sync_state WHERE source = 'opencode_zen';`,
			`DELETE FROM model_routes WHERE primary_channel = 'zen' AND channels_json = '["zen"]' AND is_customized = 0;`,
		},
	},
	{
		version: 3,
		name:    "purge_zen_only_routes",
		stmts: []string{
			`DELETE FROM model_routes WHERE primary_channel = 'zen' AND channels_json IN ('["zen"]', '[]');`,
		},
	},
}

func runMigrations(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at DATETIME NOT NULL
	);`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	var current int
	if err := db.QueryRow(`SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("query schema version: %w", err)
	}

	for _, m := range schemaMigrations {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration v%d: %w", m.version, err)
		}
		for _, stmt := range m.stmts {
			if _, err := tx.Exec(stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("exec migration v%d (%s): %w", m.version, m.name, err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`, m.version, m.name, time.Now().UTC()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration v%d: %w", m.version, err)
		}
	}
	return nil
}
