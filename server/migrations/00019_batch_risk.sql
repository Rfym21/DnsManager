-- +goose Up
CREATE TABLE dns_batch_reservations (
    id VARCHAR(32) PRIMARY KEY,
    domain_id VARCHAR(32) NOT NULL,
    job_id VARCHAR(32) NULL,
    expires_at DATETIME(6) NOT NULL,
    impact_ciphertext MEDIUMTEXT NOT NULL,
    FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE
);
CREATE INDEX dns_batch_domain ON dns_batch_reservations(domain_id,expires_at);
CREATE INDEX dns_batch_expiry ON dns_batch_reservations(expires_at);
-- +goose Down
DROP TABLE dns_batch_reservations;
