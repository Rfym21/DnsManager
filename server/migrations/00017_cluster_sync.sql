-- +goose Up
-- Retain bindings if an account or namespace is unregistered. An old policy
-- must never be rebound to a newly created local domain with the same name.
CREATE TABLE cluster_sync_policies (
    id VARCHAR(32) PRIMARY KEY,
    domain_id VARCHAR(32) NOT NULL,
    owner_id VARCHAR(32) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    revision BIGINT NOT NULL,
    config_ciphertext LONGTEXT NOT NULL,
    report_ciphertext LONGTEXT NOT NULL,
    last_scan_at DATETIME(6),
    next_run_at DATETIME(6),
    last_error VARCHAR(255) NOT NULL DEFAULT '',
    scan_id VARCHAR(32) NOT NULL DEFAULT '',
    snapshot_id VARCHAR(32) NOT NULL DEFAULT '',
    plan_id VARCHAR(32) NOT NULL DEFAULT '',
    job_id VARCHAR(32) NOT NULL DEFAULT ''
);
CREATE INDEX cluster_sync_due ON cluster_sync_policies(mode,next_run_at);
CREATE TABLE cluster_record_owners (
    domain_id VARCHAR(32) NOT NULL,
    group_key VARCHAR(64) NOT NULL,
    policy_id VARCHAR(32) NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    PRIMARY KEY(domain_id,group_key),
    FOREIGN KEY(policy_id) REFERENCES cluster_sync_policies(id)
);
-- +goose Down
DROP TABLE cluster_record_owners;
DROP TABLE cluster_sync_policies;
