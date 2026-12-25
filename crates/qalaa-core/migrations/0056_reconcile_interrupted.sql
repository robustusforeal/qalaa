-- Set on a deployment a panel stop cut off while it ran, until its container on the server
-- has been dealt with.
ALTER TABLE deployments ADD COLUMN reconcile boolean NOT NULL DEFAULT false;
