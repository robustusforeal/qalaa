-- A hand restart holds the app through a lease, so no deploy, rollback or recovery can start
-- while the container is being restarted. A crash only lets the lease run out.
ALTER TABLE apps ADD COLUMN restart_until TIMESTAMPTZ;
