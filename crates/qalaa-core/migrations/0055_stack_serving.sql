-- Whether a stack's containers are serving: set by a run that ends `running`, cleared by
-- `stopped`. A redeploy, running or failed, leaves it, so the domains stay routed.
ALTER TABLE app_stacks ADD COLUMN serving boolean NOT NULL DEFAULT false;
UPDATE app_stacks SET serving = true WHERE status = 'running';
