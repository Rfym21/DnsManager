-- +goose Up
CREATE TABLE zone_history_policies (
    domain_id VARCHAR(32) PRIMARY KEY,
    account_id VARCHAR(32) NOT NULL,
    owner_id VARCHAR(32) NOT NULL,
    version BIGINT NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    notify_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    doh_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    interval_hours INTEGER NOT NULL DEFAULT 6,
    retention_days INTEGER NOT NULL DEFAULT 30,
    mute_until DATETIME(6),
    baseline_id VARCHAR(32) NOT NULL DEFAULT '',
    last_error VARCHAR(128) NOT NULL DEFAULT '',
    next_run_at DATETIME(6),
    last_attempt_at DATETIME(6),
    last_generation BIGINT NOT NULL DEFAULT 0,
    FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE
);
CREATE INDEX zone_history_due ON zone_history_policies(enabled,next_run_at);
CREATE INDEX zone_history_rate ON zone_history_policies(account_id,last_attempt_at);
CREATE TABLE zone_history_alerts (
    id VARCHAR(32) PRIMARY KEY,
    domain_id VARCHAR(32) NOT NULL,
    group_key VARCHAR(64) NOT NULL,
    group_ciphertext TEXT NOT NULL,
    snapshot_id VARCHAR(32) NOT NULL,
    baseline_id VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    public_status VARCHAR(16) NOT NULL,
    opened_at DATETIME(6) NOT NULL,
    closed_at DATETIME(6),
    ignore_until DATETIME(6),
    notified BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY(domain_id) REFERENCES zone_history_policies(domain_id) ON DELETE CASCADE
);
CREATE INDEX zone_history_open ON zone_history_alerts(domain_id,status,opened_at);
CREATE TABLE zone_history_checks (
    snapshot_id VARCHAR(32) PRIMARY KEY,
    baseline_id VARCHAR(32) NOT NULL,
    checks_ciphertext LONGTEXT NOT NULL,
    FOREIGN KEY(snapshot_id) REFERENCES zone_snapshots(id) ON DELETE CASCADE
);
-- +goose Down
DROP TABLE zone_history_checks;
DROP TABLE zone_history_alerts;
DROP TABLE zone_history_policies;
