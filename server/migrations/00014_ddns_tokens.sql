-- +goose Up
CREATE TABLE ddns_tokens (
    id VARCHAR(32) PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    user_id VARCHAR(32) NOT NULL,
    domain_id VARCHAR(32) NOT NULL,
    account_id VARCHAR(32) NOT NULL,
    provider VARCHAR(64) NOT NULL,
    provider_domain_id VARCHAR(255) NOT NULL,
    record_id VARCHAR(128) NOT NULL,
    hostname VARCHAR(253) NOT NULL,
    record_type VARCHAR(4) NOT NULL,
    label VARCHAR(80) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    last_used_at DATETIME(6) NULL,
    revoked_at DATETIME(6) NULL,
    window_end DATETIME(6) NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    FOREIGN KEY(account_id) REFERENCES provider_accounts(id) ON DELETE CASCADE,
    CHECK (record_type IN ('A','AAAA'))
);
CREATE INDEX ddns_tokens_domain ON ddns_tokens(domain_id,user_id);
-- +goose Down
DROP TABLE ddns_tokens;
