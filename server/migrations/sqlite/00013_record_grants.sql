-- +goose Up
CREATE TABLE record_grants (
    user_id VARCHAR(32) NOT NULL,
    domain_id VARCHAR(32) NOT NULL,
    generation VARCHAR(32) NOT NULL,
    rules_json JSON NOT NULL CHECK (json_valid(rules_json)),
    PRIMARY KEY (user_id, domain_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

-- +goose Down
-- The remaining record:* permissions are deliberately unreadable to older servers.
DROP TABLE record_grants;
