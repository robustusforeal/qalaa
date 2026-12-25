-- Where a backup was written, for backups left behind by a change of endpoint or bucket.
-- NULL means the store configured now. Retention never deletes a row of another store.
ALTER TABLE backups ADD COLUMN store TEXT;
