-- An index for every foreign key that had none, so deleting a parent row does not scan the
-- child table. Only new indexes: safe while the previous panel version still runs.
CREATE INDEX IF NOT EXISTS invites_created_by_fk_idx ON invites (created_by);
CREATE INDEX IF NOT EXISTS deployments_rollback_of_fk_idx ON deployments (rollback_of);
CREATE INDEX IF NOT EXISTS domains_redirect_to_fk_idx ON domains (redirect_to);
CREATE INDEX IF NOT EXISTS app_build_config_builder_server_id_fk_idx ON app_build_config (builder_server_id);
CREATE INDEX IF NOT EXISTS backup_targets_drill_server_id_fk_idx ON backup_targets (drill_server_id);
CREATE INDEX IF NOT EXISTS backup_targets_server_id_fk_idx ON backup_targets (server_id);
CREATE INDEX IF NOT EXISTS backup_drills_backup_id_fk_idx ON backup_drills (backup_id);
CREATE INDEX IF NOT EXISTS alert_rules_app_id_fk_idx ON alert_rules (app_id);
CREATE INDEX IF NOT EXISTS alert_rules_server_id_fk_idx ON alert_rules (server_id);
CREATE INDEX IF NOT EXISTS alert_history_rule_id_fk_idx ON alert_history (rule_id);
CREATE INDEX IF NOT EXISTS terminal_sessions_server_id_fk_idx ON terminal_sessions (server_id);
CREATE INDEX IF NOT EXISTS terminal_sessions_user_id_fk_idx ON terminal_sessions (user_id);
CREATE INDEX IF NOT EXISTS restores_backup_id_fk_idx ON restores (backup_id);
CREATE INDEX IF NOT EXISTS restores_safety_backup_id_fk_idx ON restores (safety_backup_id);
CREATE INDEX IF NOT EXISTS rollouts_deployment_id_fk_idx ON rollouts (deployment_id);
CREATE INDEX IF NOT EXISTS auto_rollback_watches_deployment_id_fk_idx ON auto_rollback_watches (deployment_id);
CREATE INDEX IF NOT EXISTS alert_outbox_history_id_fk_idx ON alert_outbox (history_id);
CREATE INDEX IF NOT EXISTS alert_mutes_app_id_fk_idx ON alert_mutes (app_id);
CREATE INDEX IF NOT EXISTS alert_mutes_server_id_fk_idx ON alert_mutes (server_id);
