-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 13: links with which someone without an account can watch the traffic. Also used for
-- PostgreSQL.

CREATE TABLE shares (
    id TEXT PRIMARY KEY,
    -- SHA-256 of the secret in the link, as hexadecimal digits.
    hash TEXT NOT NULL UNIQUE,
    -- Whose authenticator renews it.
    creator BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- JSON list. All applications when empty.
    apps TEXT NOT NULL,
    -- hidden, masked or full.
    addresses TEXT NOT NULL,
    hours BIGINT NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    -- SHA-256 of the cookie of the only device that can use it. Absent until one does.
    device TEXT,
    device_name TEXT,
    device_address TEXT,
    seen BIGINT
);
