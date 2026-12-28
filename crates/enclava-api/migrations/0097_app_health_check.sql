-- Opt-in app health check from the create request. NULL means none; the
-- health_path/health_interval_seconds/health_timeout_seconds defaults of 0033
-- were never read and do not turn a check on.
ALTER TABLE apps ADD COLUMN health_check jsonb;
