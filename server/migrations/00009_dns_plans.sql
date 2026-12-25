-- +goose Up
CREATE TABLE dns_plans (
    id VARCHAR(32) PRIMARY KEY,
    owner_id VARCHAR(32) NOT NULL,
    target_domain_id VARCHAR(32) NOT NULL,
    job_id VARCHAR(32) NOT NULL UNIQUE,
    apply_job_id VARCHAR(32) NULL UNIQUE,
    status VARCHAR(16) NOT NULL,
    request_key VARCHAR(64) NULL UNIQUE,
    request_hash VARCHAR(64) NULL,
    version VARCHAR(64) NOT NULL DEFAULT '',
    data_ciphertext LONGTEXT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL
);
CREATE INDEX dns_plans_owner ON dns_plans(owner_id,created_at);
CREATE INDEX dns_plans_target ON dns_plans(target_domain_id,status);
CREATE INDEX dns_plans_expiry ON dns_plans(status,expires_at);
CREATE TABLE dns_plan_items (
    plan_id VARCHAR(32) NOT NULL,
    group_key VARCHAR(64) NOT NULL,
    state VARCHAR(16) NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    PRIMARY KEY(plan_id,group_key),
    FOREIGN KEY(plan_id) REFERENCES dns_plans(id) ON DELETE CASCADE
);
CREATE INDEX dns_plan_results ON dns_plan_items(group_key,state,updated_at);
-- +goose Down
DROP TABLE dns_plan_items;
DROP TABLE dns_plans;
