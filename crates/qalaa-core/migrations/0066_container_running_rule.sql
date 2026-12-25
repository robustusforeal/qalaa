-- Fires when qalaa-proxy or the container of an app stays stopped for two minutes.
INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs)
VALUES ('container_running', 'lt', 1, 120, 'critical', 900);
