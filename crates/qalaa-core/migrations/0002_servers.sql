-- Servers managed over plain SSH. The host key fingerprint is pinned by the operator
-- when the server is added; an unknown or changed key is refused at connect time.
CREATE TABLE servers (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                  TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    host                  TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
    port                  INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    ssh_user              TEXT NOT NULL CHECK (length(ssh_user) BETWEEN 1 AND 64),
    host_key_fingerprint  TEXT NOT NULL CHECK (host_key_fingerprint LIKE 'SHA256:%'),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
