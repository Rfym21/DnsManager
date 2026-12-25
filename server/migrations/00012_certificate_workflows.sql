-- +goose Up
-- Only references, integer parameters and typed checkpoints are stored here.
-- Configuration, CA material and deployment receipts remain in objects/jobs.
CREATE TABLE certificate_workflows (
    id VARCHAR(32) PRIMARY KEY,
    certificate_id VARCHAR(32) NOT NULL,
    version BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    state VARCHAR(16) NOT NULL,
    published_certificate VARCHAR(32) UNIQUE,
    automatic BOOLEAN NOT NULL,
    owner_id VARCHAR(32) NOT NULL,
    definition LONGTEXT NOT NULL,
    bindings LONGTEXT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE (certificate_id, version)
);
CREATE INDEX certificate_workflow_schedule ON certificate_workflows (automatic, state);
CREATE TABLE certificate_workflow_runs (
    id VARCHAR(32) PRIMARY KEY,
    workflow_id VARCHAR(32) NOT NULL,
    certificate_id VARCHAR(32) NOT NULL,
    version BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    state VARCHAR(16) NOT NULL,
    active_certificate VARCHAR(32) UNIQUE,
    occurrence_key VARCHAR(160) NOT NULL UNIQUE,
    owner_id VARCHAR(32) NOT NULL,
    checkpoint_data LONGTEXT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    FOREIGN KEY (workflow_id) REFERENCES certificate_workflows(id)
);
CREATE INDEX certificate_workflow_active ON certificate_workflow_runs (state, updated_at);
-- +goose Down
DROP TABLE certificate_workflow_runs;
DROP TABLE certificate_workflows;
