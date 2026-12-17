-- An Owner can switch a user off without deleting it, so audit rows keep their user reference.
-- A disabled user cannot sign in by any path, and the sessions and API tokens of that user
-- stop working. The Owner account is never disabled (the code refuses it).
ALTER TABLE users ADD COLUMN disabled_at TIMESTAMPTZ;
