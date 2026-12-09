-- A session created by consuming the setup token or an invite may enrol a second factor.
-- A plain password login of a never-enrolled account never gets one.
ALTER TABLE sessions DROP CONSTRAINT sessions_stage_check;
ALTER TABLE sessions ADD CONSTRAINT sessions_stage_check
    CHECK (stage IN ('password_ok', 'enrol', 'full'));
