-- Transport/policy only: opaque MLS ciphertext; clients verify all cryptography.
ALTER TABLE conversations
    ADD COLUMN crypto_cursor bigint NOT NULL DEFAULT 0 CHECK (crypto_cursor >= 0),
    ADD COLUMN crypto_epoch bigint NOT NULL DEFAULT 0 CHECK (crypto_epoch >= 0),
    ADD COLUMN roster_version bigint NOT NULL DEFAULT 1 CHECK (roster_version > 0),
    ADD COLUMN applied_version bigint NOT NULL DEFAULT 0 CHECK (applied_version >= 0),
    ADD COLUMN crypto_roster text NOT NULL DEFAULT '[]',
    ADD COLUMN archived boolean NOT NULL DEFAULT false,
    ADD COLUMN creator_id uuid REFERENCES users(id);
-- Historical original creators are unavailable after owner transfers; current
-- owner is the best known attribution. Historical NULL owners remain unknown.
UPDATE conversations SET creator_id=owner_id WHERE direct_low IS NULL;
CREATE INDEX conversations_creator ON conversations(creator_id);
-- creator_id is immutable in application code and survives transfer/archive.
CREATE TABLE crypto_write_limits (
    account_id uuid PRIMARY KEY REFERENCES users(id),
    window_started timestamptz NOT NULL,
    writes integer NOT NULL CHECK (writes BETWEEN 1 AND 120)
);
CREATE TABLE crypto_devices (
    account_id uuid PRIMARY KEY REFERENCES users(id),
    device_id uuid NOT NULL UNIQUE,
    signature_key bytea NOT NULL CHECK (octet_length(signature_key) = 32),
    UNIQUE (account_id, device_id)
);
CREATE TABLE crypto_preparations (
    conversation_id uuid NOT NULL REFERENCES conversations(id),
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL REFERENCES users(id),
    device_id uuid NOT NULL REFERENCES crypto_devices(device_id),
    roster_version bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    completed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (conversation_id, operation_id)
);
CREATE TABLE crypto_packages (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    bytes bytea NOT NULL CHECK (octet_length(bytes) BETWEEN 1 AND 131072),
    reference bytea NOT NULL UNIQUE CHECK (octet_length(reference) BETWEEN 1 AND 128),
    expires_at timestamptz NOT NULL,
    burned boolean NOT NULL DEFAULT false,
    conversation_id uuid,
    operation_id uuid,
    FOREIGN KEY (account_id, device_id) REFERENCES crypto_devices(account_id, device_id),
    FOREIGN KEY (conversation_id, operation_id) REFERENCES crypto_preparations(conversation_id, operation_id),
    CHECK ((conversation_id IS NULL) = (operation_id IS NULL)),
    CHECK (conversation_id IS NULL OR burned)
);
CREATE INDEX crypto_packages_inventory ON crypto_packages(device_id, expires_at) WHERE NOT burned;
CREATE TABLE crypto_events (
    conversation_id uuid NOT NULL REFERENCES conversations(id),
    cursor bigint NOT NULL CHECK (cursor > 0),
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL REFERENCES users(id),
    device_id uuid NOT NULL REFERENCES crypto_devices(device_id),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    kind text NOT NULL CHECK (kind IN ('init','commit','application')),
    epoch bigint NOT NULL CHECK (epoch > 0),
    roster_version bigint NOT NULL CHECK (roster_version > 0),
    bytes bytea NOT NULL CHECK (octet_length(bytes) BETWEEN 1 AND 131072),
    roster text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (conversation_id, cursor),
    UNIQUE (conversation_id, operation_id),
    CHECK (kind <> 'application' OR octet_length(bytes) <= 32768)
);
CREATE TABLE crypto_welcomes (
    conversation_id uuid NOT NULL,
    device_id uuid NOT NULL REFERENCES crypto_devices(device_id),
    package_id uuid NOT NULL UNIQUE REFERENCES crypto_packages(id),
    cursor bigint NOT NULL,
    epoch bigint NOT NULL,
    bytes bytea NOT NULL CHECK (octet_length(bytes) BETWEEN 1 AND 131072),
    roster text NOT NULL,
    PRIMARY KEY (conversation_id, device_id),
    FOREIGN KEY (conversation_id, cursor) REFERENCES crypto_events(conversation_id, cursor)
);
-- Keep lifetime quota scans bounded while holding the global policy lock.
CREATE INDEX crypto_events_account ON crypto_events(account_id);
CREATE INDEX crypto_packages_account ON crypto_packages(account_id);
CREATE INDEX crypto_preparations_account ON crypto_preparations(account_id);
-- Rows are never recycled or deleted on leave. A reservation burns a package
-- immediately, including when its 5-minute lease expires or a roster changes.
-- All authorization-sensitive writes acquire pg_advisory_xact_lock(706318421)
-- before any row locks (see main::authorized). No server-side private keys.
