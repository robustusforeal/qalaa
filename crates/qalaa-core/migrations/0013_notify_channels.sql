-- Alert channels besides email and the signed webhook: Slack, Discord and Telegram.
--
-- One new table, so this is safe to apply while the previous panel version still runs.
-- To undo: DROP TABLE alert_channels.

-- One row per channel kind. `secret_enc` is the incoming-webhook address (Slack, Discord)
-- or the bot token (Telegram), sealed and bound to the kind. `chat_id` is the Telegram
-- chat to post in and is empty for the other kinds.
CREATE TABLE alert_channels (
    kind        TEXT PRIMARY KEY CHECK (kind IN ('slack', 'discord', 'telegram')),
    secret_enc  BYTEA NOT NULL,
    chat_id     TEXT NOT NULL DEFAULT '' CHECK (length(chat_id) <= 64),
    enabled     BOOLEAN NOT NULL DEFAULT true,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
