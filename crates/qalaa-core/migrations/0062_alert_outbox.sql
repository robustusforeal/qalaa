-- Alert notifications waiting to be sent: one row per channel of one notice, so a failed
-- send is tried again, a panel restart does not lose it, and a channel that already got it
-- is not sent it twice.
-- To undo: DROP TABLE alert_outbox;
CREATE TABLE alert_outbox (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    notice      uuid        NOT NULL,
    -- The history row of a rule alert. Empty for a backup, drill or export notice.
    history_id  bigint      REFERENCES alert_history (id) ON DELETE CASCADE,
    channel     text        NOT NULL,
    event       text        NOT NULL,
    metric      text        NOT NULL,
    severity    text        NOT NULL,
    target      text        NOT NULL,
    label       text        NOT NULL,
    value       double precision,
    threshold   double precision NOT NULL,
    at          bigint      NOT NULL,
    status      text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ok', 'failed')),
    attempts    integer     NOT NULL DEFAULT 0,
    next_at     timestamptz NOT NULL DEFAULT now(),
    -- A short reason that never holds an address or anything a receiver sent back.
    error       text        NOT NULL DEFAULT '',
    audited     boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_outbox_pending_idx ON alert_outbox (next_at) WHERE status = 'pending';
CREATE INDEX alert_outbox_notice_idx ON alert_outbox (notice);
CREATE INDEX alert_outbox_unaudited_idx ON alert_outbox (notice) WHERE NOT audited;
