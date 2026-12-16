-- Apply once as a migration role. No credentials or message bodies.
CREATE TABLE IF NOT EXISTS bridge_generation (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 revision bigint NOT NULL DEFAULT 0
);
INSERT INTO bridge_generation DEFAULT VALUES ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS bridge_requests (
 id uuid PRIMARY KEY, subject text NOT NULL, operation text NOT NULL,
 dedup text UNIQUE NOT NULL, fingerprint text NOT NULL,
 account text, recipients integer, message_id text,
 state text NOT NULL CHECK(state IN ('pending','running','submitted','unknown','temporary_failure','permanent_failure','failed','done','rejected','expired','confirmed_sent','confirmed_failed')),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL, lease_until timestamptz,
 result jsonb
);
CREATE INDEX IF NOT EXISTS bridge_expiry ON bridge_requests(expires_at);
CREATE TABLE IF NOT EXISTS bridge_audit (
 account text NOT NULL, occurred_at timestamptz NOT NULL DEFAULT now(),
 recipients integer NOT NULL, outcome text NOT NULL
);
CREATE INDEX IF NOT EXISTS bridge_audit_time ON bridge_audit(occurred_at);
