-- Phase 2b: scheduled backups, restore drills and audit export.
--
-- New tables only, plus one change to an existing function. Nothing is rewritten or
-- locked for long, so this is safe to apply while the previous panel version still runs.
-- To undo: drop the five new tables and `audit_prune_exported`, and put the old body of
-- `audit_log_forbid_mutation` back (it raised the exception unconditionally).
--
-- The audit log stays append-only. Its trigger function now lets ONE path delete rows:
-- `audit_prune_exported`, which sets a transaction-local flag, deletes only rows that are
-- older than the retention and inside a verified export, and writes its own audit row.
-- The application database role should have no DELETE privilege on `audit_log`; it only
-- needs EXECUTE on this function (SECURITY DEFINER runs it as the migration owner).

-- One S3-compatible store for backups and audit exports. The keys are sealed.
CREATE TABLE backup_storage (
    singleton             BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    endpoint              TEXT NOT NULL CHECK (endpoint ~ '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$'),
    region                TEXT NOT NULL CHECK (region ~ '^[a-z0-9-]{1,32}$'),
    bucket                TEXT NOT NULL CHECK (bucket ~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'),
    path_style            BOOLEAN NOT NULL DEFAULT true,
    access_key_enc        BYTEA NOT NULL,
    secret_key_enc        BYTEA NOT NULL,
    -- Ask the store for Object Lock (governance mode) this many days. NULL means off.
    object_lock_days      INTEGER CHECK (object_lock_days IS NULL OR object_lock_days BETWEEN 1 AND 3650),
    audit_export_next_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    audit_last_error_code TEXT,
    audit_last_attempt_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE backup_targets (
    id                UUID PRIMARY KEY,
    app_id            UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    server_id         UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name              TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    kind              TEXT NOT NULL CHECK (kind IN ('postgres', 'mysql', 'volume')),
    container         TEXT CHECK (container IS NULL OR container ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    db_name           TEXT CHECK (db_name IS NULL OR db_name ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$'),
    db_user           TEXT CHECK (db_user IS NULL OR db_user ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$'),
    -- MySQL: the variable inside the container that holds the password. Never a value.
    password_env      TEXT CHECK (password_env IS NULL OR password_env ~ '^[A-Za-z_][A-Za-z0-9_]{0,62}$'),
    volume            TEXT CHECK (volume IS NULL OR volume ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    frequency         TEXT NOT NULL CHECK (frequency IN ('hourly', 'daily')),
    at_hour           SMALLINT NOT NULL DEFAULT 0 CHECK (at_hour BETWEEN 0 AND 23),
    at_minute         SMALLINT NOT NULL DEFAULT 0 CHECK (at_minute BETWEEN 0 AND 59),
    retention         INTEGER NOT NULL CHECK (retention BETWEEN 1 AND 365),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    next_run_at       TIMESTAMPTZ NOT NULL,
    drill_enabled     BOOLEAN NOT NULL DEFAULT true,
    drill_every_days  INTEGER NOT NULL DEFAULT 7 CHECK (drill_every_days BETWEEN 1 AND 90),
    -- The server that runs the throwaway container. NULL means the target's own server.
    drill_server_id   UUID REFERENCES servers(id) ON DELETE SET NULL,
    drill_image       TEXT NOT NULL DEFAULT 'postgres:16-alpine' CHECK (length(drill_image) <= 200),
    drill_table       TEXT CHECK (drill_table IS NULL OR drill_table ~ '^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$'),
    next_drill_at     TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (app_id, name),
    CHECK (
        (kind = 'volume' AND volume IS NOT NULL)
        OR (kind <> 'volume' AND container IS NOT NULL AND db_name IS NOT NULL AND db_user IS NOT NULL)
    )
);
CREATE INDEX backup_targets_due_idx ON backup_targets (next_run_at) WHERE enabled;

CREATE TABLE backups (
    id            UUID PRIMARY KEY,
    target_id     UUID NOT NULL REFERENCES backup_targets(id) ON DELETE CASCADE,
    status        TEXT NOT NULL CHECK (status IN ('due', 'running', 'succeeded', 'failed')),
    trigger       TEXT NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by  UUID,
    object_key    TEXT,
    size_bytes    BIGINT CHECK (size_bytes IS NULL OR size_bytes >= 0),
    -- SHA-256 of the stored (encrypted) object.
    sha256        TEXT CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    error_code    TEXT,
    error_detail  TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);
-- A job is claimed with UPDATE ... WHERE status = 'due'. This index also makes sure a
-- target never has two jobs waiting or running, whoever asks (schedule or button).
CREATE UNIQUE INDEX backups_one_active_per_target ON backups (target_id) WHERE status IN ('due', 'running');
CREATE INDEX backups_target_created_idx ON backups (target_id, created_at DESC);
CREATE INDEX backups_queue_idx ON backups (created_at) WHERE status = 'due';

CREATE TABLE backup_drills (
    id            UUID PRIMARY KEY,
    target_id     UUID NOT NULL REFERENCES backup_targets(id) ON DELETE CASCADE,
    backup_id     UUID REFERENCES backups(id) ON DELETE SET NULL,
    status        TEXT NOT NULL CHECK (status IN ('due', 'running', 'passed', 'failed')),
    trigger       TEXT NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by  UUID,
    rows_checked  BIGINT,
    error_code    TEXT,
    error_detail  TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX drills_one_active_per_target ON backup_drills (target_id) WHERE status IN ('due', 'running');
CREATE INDEX drills_target_created_idx ON backup_drills (target_id, created_at DESC);
CREATE INDEX drills_queue_idx ON backup_drills (created_at) WHERE status = 'due';

-- One row per exported file. `file_sha256` is the hash of the gzip file and is what the
-- next file's header carries; `stored_sha256` is the hash of the encrypted object.
CREATE TABLE audit_exports (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    first_id       BIGINT NOT NULL,
    last_id        BIGINT NOT NULL UNIQUE,
    row_count      BIGINT NOT NULL CHECK (row_count > 0),
    object_key     TEXT NOT NULL,
    file_sha256    TEXT NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
    prev_sha256    TEXT NOT NULL CHECK (prev_sha256 ~ '^[0-9a-f]{64}$'),
    stored_size    BIGINT NOT NULL,
    stored_sha256  TEXT NOT NULL CHECK (stored_sha256 ~ '^[0-9a-f]{64}$'),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at    TIMESTAMPTZ,
    pruned_at      TIMESTAMPTZ,
    CHECK (first_id <= last_id)
);

-- Existing function, new body: still refuses everything, except a row DELETE inside
-- `audit_prune_exported` (the flag is transaction-local and only that function sets it).
CREATE OR REPLACE FUNCTION audit_log_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'DELETE' AND TG_LEVEL = 'ROW'
       AND current_setting('qalaa.audit_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = '42501';
END;
$fn$;

-- Deletes audit rows older than `keep_days` (never fewer than 365) that are inside a
-- verified export, where every earlier export is verified too. Writes one audit row that
-- says what was removed. Returns the number of rows deleted.
CREATE FUNCTION audit_prune_exported(keep_days INTEGER) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $fn$
DECLARE
    upto   BIGINT;
    n      BIGINT;
BEGIN
    IF keep_days IS NULL OR keep_days < 365 THEN
        RAISE EXCEPTION 'audit retention is at least 365 days';
    END IF;
    SELECT max(e.last_id) INTO upto
      FROM audit_exports e
     WHERE e.verified_at IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM audit_exports x WHERE x.verified_at IS NULL AND x.id <= e.id);
    IF upto IS NULL THEN
        RETURN 0;
    END IF;
    PERFORM set_config('qalaa.audit_prune', 'on', true);
    DELETE FROM audit_log WHERE id <= upto AND at < now() - make_interval(days => keep_days);
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('qalaa.audit_prune', 'off', true);
    IF n > 0 THEN
        UPDATE audit_exports SET pruned_at = now()
         WHERE pruned_at IS NULL AND verified_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.id BETWEEN audit_exports.first_id AND audit_exports.last_id);
    END IF;
    INSERT INTO audit_log (actor_kind, actor_id, action, resource, outcome, detail)
    VALUES ('system', 'qalaa', 'audit.prune', 'audit_log', 'success',
            jsonb_build_object('deleted', n, 'up_to_id', upto, 'older_than_days', keep_days));
    RETURN n;
END;
$fn$;
