CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor_issuer text NOT NULL CHECK (actor_issuer <> ''),
    actor_subject text NOT NULL CHECK (actor_subject <> ''),
    actor_type text NOT NULL CHECK (actor_type IN ('person', 'service')),
    actor_method text NOT NULL CHECK (actor_method IN ('oidc', 'session', 'api_key')),
    action text NOT NULL CHECK (action <> ''),
    target_type text NOT NULL CHECK (target_type <> ''),
    target_id text NOT NULL CHECK (target_id <> ''),
    reason text NOT NULL DEFAULT '',
    result text NOT NULL CHECK (result IN ('succeeded', 'rejected', 'failed')),
    request_id text NOT NULL DEFAULT '',
    operation_id text NOT NULL DEFAULT '',
    diff jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(diff) = 'array'),
    CHECK (request_id <> '' OR operation_id <> ''),
    CHECK (actor_type = 'person' OR actor_method = 'api_key')
);
