-- SELO relay schema v1 (RFC-0004 §6.3). Blobs currently store ciphertext
-- in Postgres; object storage (S3) replaces the blobs table payload later.

CREATE TABLE aliases (
    alias_id      BYTEA PRIMARY KEY,
    sign_pub      BYTEA NOT NULL,
    policy_serial BIGINT NOT NULL,
    policy_doc    BYTEA NOT NULL,
    state         TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE grants (
    grant_id BYTEA PRIMARY KEY,
    alias_id BYTEA NOT NULL REFERENCES aliases(alias_id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    doc      BYTEA NOT NULL
);
CREATE INDEX grants_alias_idx ON grants(alias_id);

CREATE TABLE revocations (
    alias_id   BYTEA NOT NULL REFERENCES aliases(alias_id) ON DELETE CASCADE,
    grant_id   BYTEA NOT NULL,
    doc        BYTEA NOT NULL,
    revoked_at BIGINT NOT NULL,
    PRIMARY KEY (alias_id, grant_id)
);

CREATE TABLE usage (
    grant_id     BYTEA NOT NULL REFERENCES grants(grant_id) ON DELETE CASCADE,
    period_start BIGINT NOT NULL,
    count        BIGINT NOT NULL,
    PRIMARY KEY (grant_id, period_start)
);

CREATE TABLE challenges (
    challenge_id BYTEA PRIMARY KEY,
    alias_id     BYTEA NOT NULL REFERENCES aliases(alias_id) ON DELETE CASCADE,
    difficulty   INTEGER NOT NULL,
    expires_at   BIGINT NOT NULL,
    used         BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE messages (
    alias_id    BYTEA NOT NULL REFERENCES aliases(alias_id) ON DELETE CASCADE,
    seq         BIGINT NOT NULL,
    message_id  BYTEA NOT NULL,
    envelope    BYTEA NOT NULL,
    sha256      BYTEA NOT NULL,
    space       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    grant_id    BYTEA,
    accepted_at BIGINT NOT NULL,
    PRIMARY KEY (alias_id, seq),
    UNIQUE (alias_id, message_id)
);

CREATE TABLE blobs (
    blob_id    BYTEA PRIMARY KEY,
    ciphertext BYTEA NOT NULL,
    uploader   BYTEA NOT NULL,
    alias_id   BYTEA REFERENCES aliases(alias_id) ON DELETE SET NULL,
    expires_at BIGINT NOT NULL
);
