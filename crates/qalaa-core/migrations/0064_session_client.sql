-- Where a session was signed in from, shown on the sessions page. Removed with the session.
ALTER TABLE sessions ADD COLUMN client_ip TEXT;
ALTER TABLE sessions ADD COLUMN user_agent TEXT CHECK (length(user_agent) <= 200);
