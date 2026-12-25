-- +goose Up
CREATE TABLE identity_sources (
    kind VARCHAR(8) PRIMARY KEY,
    config_ciphertext LONGTEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    version BIGINT NOT NULL
);
CREATE TABLE identity_bindings (
    user_id VARCHAR(32) PRIMARY KEY,
    kind VARCHAR(8) NOT NULL,
    subject_hash VARCHAR(64) NOT NULL UNIQUE,
    valid_until DATETIME(6) NOT NULL,
    verified_at DATETIME(6) NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(kind) REFERENCES identity_sources(kind)
);
CREATE INDEX identity_bindings_kind ON identity_bindings(kind);
CREATE TABLE oidc_consumed (
    state_hash VARCHAR(64) PRIMARY KEY,
    expires_at DATETIME(6) NOT NULL
);
CREATE INDEX oidc_consumed_expiry ON oidc_consumed(expires_at);
-- +goose Down
-- Older versions cannot check assertion deadlines. Freeze the dedicated
-- accounts, leaving all local accounts and record restrictions untouched.
UPDATE users SET enabled=FALSE WHERE id IN (SELECT user_id FROM identity_bindings);
DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM identity_bindings);
DELETE FROM api_tokens WHERE user_id IN (SELECT user_id FROM identity_bindings);
DELETE FROM login_tickets WHERE issuer_id IN (SELECT user_id FROM identity_bindings);
DELETE FROM domain_grants WHERE user_id IN (SELECT user_id FROM identity_bindings);
UPDATE ddns_tokens SET revoked_at=CURRENT_TIMESTAMP WHERE revoked_at IS NULL AND user_id IN (SELECT user_id FROM identity_bindings);
UPDATE jobs SET cancel_requested=TRUE WHERE state IN ('queued','retry','running') AND owner_id IN (SELECT user_id FROM identity_bindings);
DROP TABLE oidc_consumed;
DROP TABLE identity_bindings;
DROP TABLE identity_sources;
