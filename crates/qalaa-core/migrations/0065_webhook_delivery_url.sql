-- The address a delivery went to, kept only once the webhook's address changes under it.
-- To undo: ALTER TABLE webhook_deliveries DROP COLUMN sent_url;
ALTER TABLE webhook_deliveries ADD COLUMN sent_url text;
