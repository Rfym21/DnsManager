-- +goose Up
-- A payload may outlive its first capture. References protect the version,
-- while the foreign key on payload_id protects shared encrypted data.
CREATE TABLE zone_snapshot_payloads (
    id VARCHAR(32) PRIMARY KEY,
    domain_id VARCHAR(32) NOT NULL,
    account_id VARCHAR(32) NOT NULL,
    size_bytes BIGINT NOT NULL,
    chunk_count INTEGER NOT NULL
);
CREATE TABLE zone_snapshot_chunks (
    snapshot_id VARCHAR(32) NOT NULL,
    chunk_no INTEGER NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    PRIMARY KEY(snapshot_id,chunk_no),
    FOREIGN KEY(snapshot_id) REFERENCES zone_snapshot_payloads(id) ON DELETE CASCADE
);
CREATE TABLE zone_snapshots (
    id VARCHAR(32) PRIMARY KEY,
    domain_id VARCHAR(32) NOT NULL,
    account_id VARCHAR(32) NOT NULL,
    provider VARCHAR(64) NOT NULL,
    zone VARCHAR(255) NOT NULL,
    source VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    generation BIGINT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 0,
    record_count INTEGER NOT NULL DEFAULT 0,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    payload_id VARCHAR(32),
    manifest_ciphertext TEXT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    completed_at DATETIME(6),
    UNIQUE(domain_id,generation),
    FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    FOREIGN KEY(account_id) REFERENCES provider_accounts(id),
    FOREIGN KEY(payload_id) REFERENCES zone_snapshot_payloads(id)
);
CREATE INDEX zone_snapshot_latest ON zone_snapshots(domain_id,status,generation);
CREATE INDEX zone_snapshot_data ON zone_snapshots(payload_id);
CREATE TABLE zone_snapshot_refs (
    snapshot_id VARCHAR(32) NOT NULL,
    ref_type VARCHAR(32) NOT NULL,
    ref_id VARCHAR(64) NOT NULL,
    PRIMARY KEY(snapshot_id,ref_type,ref_id),
    FOREIGN KEY(snapshot_id) REFERENCES zone_snapshots(id)
);
-- +goose Down
DROP TABLE zone_snapshot_refs;
DROP TABLE zone_snapshots;
DROP TABLE zone_snapshot_chunks;
DROP TABLE zone_snapshot_payloads;
