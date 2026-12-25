-- +goose Up
CREATE TABLE passkeys (
    id VARCHAR(32) NOT NULL PRIMARY KEY,
    user_id VARCHAR(32) NOT NULL,
    name VARCHAR(80) NOT NULL,
    credential_hash VARCHAR(64) NOT NULL UNIQUE,
    credential_ciphertext LONGTEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL,
    last_used_at DATETIME(6) NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX passkeys_user ON passkeys(user_id);

CREATE TABLE passkey_challenges (
    id VARCHAR(32) NOT NULL PRIMARY KEY,
    peer_hash VARCHAR(64) NOT NULL,
    state_ciphertext LONGTEXT NOT NULL,
    expires_at DATETIME(6) NOT NULL
);
CREATE INDEX passkey_challenges_expiry ON passkey_challenges(expires_at);
CREATE INDEX passkey_challenges_peer ON passkey_challenges(peer_hash);

CREATE TABLE passkey_sessions (
    token_hash VARCHAR(64) NOT NULL PRIMARY KEY,
    passkey_id VARCHAR(32) NOT NULL,
    FOREIGN KEY (token_hash) REFERENCES sessions(token_hash) ON DELETE CASCADE,
    FOREIGN KEY (passkey_id) REFERENCES passkeys(id) ON DELETE CASCADE
);
CREATE INDEX passkey_sessions_credential ON passkey_sessions(passkey_id);

-- +goose Down
DROP TABLE passkey_sessions;
DROP TABLE passkey_challenges;
DROP TABLE passkeys;
