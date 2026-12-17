-- A deleted or expired terminal recording keeps its session row. This column tells
-- "recording deleted" apart from "never recorded".
ALTER TABLE terminal_sessions ADD COLUMN recording_deleted_at TIMESTAMPTZ;
