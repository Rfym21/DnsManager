-- +goose Up
CREATE TABLE certificate_check_policies (
    deployment_id VARCHAR(32) PRIMARY KEY,
    version BIGINT NOT NULL,
    enabled BOOLEAN NOT NULL,
    seen_version BIGINT NOT NULL,
    policy_ciphertext LONGTEXT NOT NULL,
    FOREIGN KEY(deployment_id) REFERENCES objects(id) ON DELETE CASCADE
);
CREATE TABLE certificate_checks (
    id VARCHAR(32) PRIMARY KEY,
    deployment_id VARCHAR(32) NOT NULL,
    receipt_id VARCHAR(64) NOT NULL,
    policy_version BIGINT NOT NULL,
    job_id VARCHAR(32) NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE(deployment_id,receipt_id,policy_version)
);
CREATE INDEX certificate_checks_history ON certificate_checks(deployment_id,created_at,id);
-- +goose Down
DROP TABLE certificate_checks;
DROP TABLE certificate_check_policies;
