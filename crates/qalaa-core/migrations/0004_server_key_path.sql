-- The private key is referenced by path on the panel host, never stored in the database.
ALTER TABLE servers ADD COLUMN ssh_key_path TEXT NOT NULL DEFAULT '' CHECK (length(ssh_key_path) <= 512);
ALTER TABLE servers ALTER COLUMN ssh_key_path DROP DEFAULT;
