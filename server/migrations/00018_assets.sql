-- +goose Up
CREATE TABLE domain_assets (
    name VARCHAR(253) PRIMARY KEY,
    version BIGINT NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    updated_at DATETIME(6) NOT NULL
);
CREATE TABLE asset_bills (
    id VARCHAR(32) PRIMARY KEY,
    asset_name VARCHAR(253) NOT NULL,
    period_start VARCHAR(10) NOT NULL,
    period_end VARCHAR(10) NOT NULL,
    currency VARCHAR(3) NOT NULL,
    due_date VARCHAR(10) NOT NULL,
    remind_on VARCHAR(10) NOT NULL,
    reminded BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL,
    data_ciphertext LONGTEXT NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    FOREIGN KEY(asset_name) REFERENCES domain_assets(name),
    UNIQUE(asset_name,period_start,period_end,currency)
);
CREATE INDEX asset_bills_due ON asset_bills(due_date,currency);
CREATE INDEX asset_bills_reminder ON asset_bills(reminded,remind_on);
-- +goose Down
DROP TABLE asset_bills;
DROP TABLE domain_assets;
