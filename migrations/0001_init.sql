-- Kigi schema. All tables are STRICT. Timestamps are Unix seconds (UTC).
-- Money is integer nano-USD (1 USD = 1e9 nUSD); prices are integer micro-USD
-- per one million tokens. JSON columns hold TEXT validated with json_valid().

-- Encrypted credentials. Plaintext never lives in the database.
CREATE TABLE secrets (
    id           TEXT PRIMARY KEY,
    purpose      TEXT NOT NULL,
    algorithm    TEXT NOT NULL DEFAULT 'aes-256-gcm',
    -- 0 = classical master-derived key, >= 1 = PQ-wrapped data encryption key.
    key_version  INTEGER NOT NULL CHECK (key_version >= 0),
    nonce        BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext   BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
) STRICT;

-- Runtime settings and crypto envelopes (JSON values).
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL CHECK (json_valid(value)),
    updated_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE policies (
    id                    TEXT PRIMARY KEY,
    name                  TEXT NOT NULL UNIQUE,
    description           TEXT NOT NULL DEFAULT '',
    is_default            INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    -- Model name patterns: exact names or a trailing '*'.
    model_patterns        TEXT NOT NULL DEFAULT '["*"]' CHECK (json_valid(model_patterns)),
    max_api_keys          INTEGER NOT NULL DEFAULT 10 CHECK (max_api_keys >= 0),
    api_key_max_ttl_secs  INTEGER CHECK (api_key_max_ttl_secs IS NULL OR api_key_max_ttl_secs > 0),
    rpm_limit             INTEGER CHECK (rpm_limit IS NULL OR rpm_limit >= 0),
    tpm_limit             INTEGER CHECK (tpm_limit IS NULL OR tpm_limit >= 0),
    max_concurrency       INTEGER CHECK (max_concurrency IS NULL OR max_concurrency >= 0),
    max_output_tokens     INTEGER CHECK (max_output_tokens IS NULL OR max_output_tokens > 0),
    daily_budget_nusd     INTEGER CHECK (daily_budget_nusd IS NULL OR daily_budget_nusd >= 0),
    monthly_budget_nusd   INTEGER CHECK (monthly_budget_nusd IS NULL OR monthly_budget_nusd >= 0),
    mcp_enabled           INTEGER NOT NULL DEFAULT 1 CHECK (mcp_enabled IN (0, 1)),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX policies_one_default ON policies (is_default) WHERE is_default = 1;

INSERT INTO policies (
    id, name, description, is_default, model_patterns, max_api_keys,
    rpm_limit, max_concurrency, mcp_enabled, created_at, updated_at
) VALUES (
    'policy_default', 'default', 'Default policy for every user without another policy',
    1, '["*"]', 10, 120, 8, 1, unixepoch(), unixepoch()
);

CREATE TABLE users (
    id                   TEXT PRIMARY KEY,
    login                TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email                TEXT COLLATE NOCASE,
    display_name         TEXT NOT NULL DEFAULT '',
    role                 TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    -- NULL means the default policy.
    policy_id            TEXT REFERENCES policies (id) ON DELETE SET NULL,
    -- Argon2id PHC string; NULL for SSO-only accounts.
    password_hash        TEXT,
    oidc_issuer          TEXT,
    oidc_subject         TEXT,
    oidc_groups          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(oidc_groups)),
    failed_logins        INTEGER NOT NULL DEFAULT 0,
    locked_until         INTEGER,
    last_login_at        INTEGER,
    password_changed_at  INTEGER,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    UNIQUE (oidc_issuer, oidc_subject),
    CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL))
) STRICT;
CREATE INDEX users_policy ON users (policy_id);

CREATE TABLE sessions (
    id                   TEXT PRIMARY KEY,
    -- SHA-256 of the session token; the token itself is never stored.
    token_hash           BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    user_id              TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token           TEXT NOT NULL,
    auth_method          TEXT NOT NULL CHECK (auth_method IN ('local', 'oidc', 'setup')),
    ip                   TEXT,
    user_agent           TEXT,
    created_at           INTEGER NOT NULL,
    last_seen_at         INTEGER NOT NULL,
    idle_expires_at      INTEGER NOT NULL,
    absolute_expires_at  INTEGER NOT NULL,
    revoked_at           INTEGER
) STRICT;
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (absolute_expires_at);

CREATE TABLE api_keys (
    id                   TEXT PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name                 TEXT NOT NULL,
    -- HMAC-SHA-256(api_key_pepper, key).
    digest               BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    display_hint         TEXT NOT NULL,
    scopes               TEXT NOT NULL DEFAULT '["inference"]' CHECK (json_valid(scopes)),
    -- Empty array: inherit the policy.
    model_patterns       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(model_patterns)),
    mcp_servers          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mcp_servers)),
    rpm_limit            INTEGER CHECK (rpm_limit IS NULL OR rpm_limit >= 0),
    tpm_limit            INTEGER CHECK (tpm_limit IS NULL OR tpm_limit >= 0),
    daily_budget_nusd    INTEGER CHECK (daily_budget_nusd IS NULL OR daily_budget_nusd >= 0),
    monthly_budget_nusd  INTEGER CHECK (monthly_budget_nusd IS NULL OR monthly_budget_nusd >= 0),
    expires_at           INTEGER,
    last_used_at         INTEGER,
    revoked_at           INTEGER,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
) STRICT;
CREATE INDEX api_keys_user ON api_keys (user_id);

CREATE TABLE backends (
    id                     TEXT PRIMARY KEY,
    name                   TEXT NOT NULL UNIQUE,
    kind                   TEXT NOT NULL CHECK (kind IN ('openai_compat', 'ollama', 'anthropic')),
    preset                 TEXT,
    base_url               TEXT NOT NULL,
    network_scope          TEXT NOT NULL DEFAULT 'loopback'
                           CHECK (network_scope IN ('loopback', 'private', 'public')),
    api_key_secret_id      TEXT REFERENCES secrets (id) ON DELETE SET NULL,
    headers                TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(headers)),
    extra_params           TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(extra_params)),
    api_version            TEXT,
    enabled                INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    is_local               INTEGER NOT NULL DEFAULT 1 CHECK (is_local IN (0, 1)),
    priority               INTEGER NOT NULL DEFAULT 100,
    weight                 INTEGER NOT NULL DEFAULT 1 CHECK (weight >= 0),
    max_concurrency        INTEGER CHECK (max_concurrency IS NULL OR max_concurrency > 0),
    connect_timeout_ms     INTEGER NOT NULL DEFAULT 5000 CHECK (connect_timeout_ms > 0),
    first_byte_timeout_ms  INTEGER NOT NULL DEFAULT 120000 CHECK (first_byte_timeout_ms > 0),
    idle_timeout_ms        INTEGER NOT NULL DEFAULT 60000 CHECK (idle_timeout_ms > 0),
    total_timeout_ms       INTEGER NOT NULL DEFAULT 600000 CHECK (total_timeout_ms > 0),
    discovery_enabled      INTEGER NOT NULL DEFAULT 1 CHECK (discovery_enabled IN (0, 1)),
    source                 TEXT NOT NULL DEFAULT 'admin'
                           CHECK (source IN ('admin', 'config', 'setup', 'discovery')),
    health_status          TEXT CHECK (health_status IS NULL OR health_status IN ('healthy', 'degraded', 'down')),
    health_checked_at      INTEGER,
    last_error             TEXT,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
) STRICT;

CREATE TABLE models (
    id                 TEXT PRIMARY KEY,
    -- Client-visible model name.
    name               TEXT NOT NULL UNIQUE,
    display_name       TEXT NOT NULL DEFAULT '',
    description        TEXT NOT NULL DEFAULT '',
    kind               TEXT NOT NULL DEFAULT 'chat' CHECK (kind IN ('chat', 'completion', 'embedding')),
    capabilities       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(capabilities)),
    context_window     INTEGER CHECK (context_window IS NULL OR context_window > 0),
    max_output_tokens  INTEGER CHECK (max_output_tokens IS NULL OR max_output_tokens > 0),
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    visible            INTEGER NOT NULL DEFAULT 1 CHECK (visible IN (0, 1)),
    source             TEXT NOT NULL DEFAULT 'admin' CHECK (source IN ('admin', 'config', 'discovery')),
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
) STRICT;

-- Tiered prices: the tier with the highest min_input_tokens not above the
-- request's total input tokens applies.
CREATE TABLE model_prices (
    id                              TEXT PRIMARY KEY,
    model_id                        TEXT NOT NULL REFERENCES models (id) ON DELETE CASCADE,
    min_input_tokens                INTEGER NOT NULL DEFAULT 0 CHECK (min_input_tokens >= 0),
    input_micro_usd_per_mtok        INTEGER NOT NULL DEFAULT 0 CHECK (input_micro_usd_per_mtok >= 0),
    output_micro_usd_per_mtok       INTEGER NOT NULL DEFAULT 0 CHECK (output_micro_usd_per_mtok >= 0),
    cache_read_micro_usd_per_mtok   INTEGER NOT NULL DEFAULT 0 CHECK (cache_read_micro_usd_per_mtok >= 0),
    cache_write_micro_usd_per_mtok  INTEGER NOT NULL DEFAULT 0 CHECK (cache_write_micro_usd_per_mtok >= 0),
    created_at                      INTEGER NOT NULL,
    UNIQUE (model_id, min_input_tokens)
) STRICT;

CREATE TABLE model_routes (
    id              TEXT PRIMARY KEY,
    model_id        TEXT NOT NULL REFERENCES models (id) ON DELETE CASCADE,
    backend_id      TEXT NOT NULL REFERENCES backends (id) ON DELETE CASCADE,
    upstream_model  TEXT NOT NULL,
    -- Lower value = preferred tier.
    priority        INTEGER NOT NULL DEFAULT 100,
    weight          INTEGER NOT NULL DEFAULT 1 CHECK (weight >= 0),
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (model_id, backend_id, upstream_model)
) STRICT;
CREATE INDEX model_routes_backend ON model_routes (backend_id);

-- One row per metered request: inserted 'pending' with a reservation,
-- settled exactly once.
CREATE TABLE usage_events (
    id                      TEXT PRIMARY KEY,
    request_id              TEXT NOT NULL,
    user_id                 TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    api_key_id              TEXT REFERENCES api_keys (id) ON DELETE SET NULL,
    model_id                TEXT REFERENCES models (id) ON DELETE SET NULL,
    model_name              TEXT NOT NULL,
    backend_id              TEXT REFERENCES backends (id) ON DELETE SET NULL,
    route_id                TEXT REFERENCES model_routes (id) ON DELETE SET NULL,
    upstream_model          TEXT,
    endpoint                TEXT NOT NULL CHECK (endpoint IN
                            ('chat', 'completions', 'embeddings', 'messages', 'count_tokens', 'portal_chat', 'mcp')),
    status                  TEXT NOT NULL CHECK (status IN
                            ('pending', 'completed', 'failed', 'cancelled', 'orphaned')),
    estimated_input_tokens  INTEGER NOT NULL DEFAULT 0,
    reserved_output_tokens  INTEGER NOT NULL DEFAULT 0,
    input_tokens            INTEGER NOT NULL DEFAULT 0,
    output_tokens           INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens       INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens      INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens        INTEGER NOT NULL DEFAULT 0,
    usage_estimated         INTEGER NOT NULL DEFAULT 0 CHECK (usage_estimated IN (0, 1)),
    reserved_nusd           INTEGER NOT NULL DEFAULT 0 CHECK (reserved_nusd >= 0),
    cost_nusd               INTEGER NOT NULL DEFAULT 0 CHECK (cost_nusd >= 0),
    error_code              TEXT,
    latency_ms              INTEGER,
    client_ip               TEXT,
    created_at              INTEGER NOT NULL,
    settled_at              INTEGER,
    CHECK ((status = 'pending') = (settled_at IS NULL))
) STRICT;
CREATE INDEX usage_events_user_time ON usage_events (user_id, created_at);
CREATE INDEX usage_events_key_time ON usage_events (api_key_id, created_at);
CREATE INDEX usage_events_pending ON usage_events (created_at) WHERE status = 'pending';
CREATE INDEX usage_events_request ON usage_events (request_id);

-- Budget windows per user and per API key. Reservation succeeds only while
-- spent + reserved + estimate <= limit (NULL limit = unlimited, still tracked).
CREATE TABLE budget_windows (
    scope          TEXT NOT NULL CHECK (scope IN ('user', 'api_key')),
    scope_id       TEXT NOT NULL,
    period         TEXT NOT NULL CHECK (period IN ('day', 'month')),
    window_start   INTEGER NOT NULL,
    limit_nusd     INTEGER CHECK (limit_nusd IS NULL OR limit_nusd >= 0),
    spent_nusd     INTEGER NOT NULL DEFAULT 0 CHECK (spent_nusd >= 0),
    reserved_nusd  INTEGER NOT NULL DEFAULT 0 CHECK (reserved_nusd >= 0),
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (scope, scope_id, period, window_start)
) STRICT;

-- Daily roll-up for dashboards. api_key_id is '' for session (portal) usage.
CREATE TABLE usage_daily (
    day                 TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    user_id             TEXT NOT NULL,
    api_key_id          TEXT NOT NULL DEFAULT '',
    model_name          TEXT NOT NULL,
    requests            INTEGER NOT NULL DEFAULT 0,
    failed_requests     INTEGER NOT NULL DEFAULT 0,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens   INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens  INTEGER NOT NULL DEFAULT 0,
    cost_nusd           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id, api_key_id, model_name)
) STRICT;
CREATE INDEX usage_daily_user ON usage_daily (user_id, day);

CREATE TABLE conversations (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    title          TEXT NOT NULL DEFAULT '',
    model_name     TEXT NOT NULL,
    system_prompt  TEXT,
    mcp_enabled    INTEGER NOT NULL DEFAULT 0 CHECK (mcp_enabled IN (0, 1)),
    archived       INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;
CREATE INDEX conversations_user ON conversations (user_id, updated_at);

CREATE TABLE messages (
    id               TEXT PRIMARY KEY,
    conversation_id  TEXT NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    seq              INTEGER NOT NULL,
    role             TEXT NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    -- JSON array of llm::ContentPart.
    content          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(content)),
    -- JSON array of llm::ToolCall (assistant messages).
    tool_calls       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls)),
    tool_call_id     TEXT,
    status           TEXT NOT NULL DEFAULT 'complete'
                     CHECK (status IN ('complete', 'streaming', 'pending_approval', 'denied', 'error')),
    model_name       TEXT,
    usage_event_id   TEXT REFERENCES usage_events (id) ON DELETE SET NULL,
    input_tokens     INTEGER,
    output_tokens    INTEGER,
    error            TEXT,
    created_at       INTEGER NOT NULL,
    UNIQUE (conversation_id, seq)
) STRICT;

CREATE TABLE mcp_servers (
    id               TEXT PRIMARY KEY,
    -- Prefix of exposed tool names ('{slug}__{tool}'); no double underscore.
    slug             TEXT NOT NULL UNIQUE CHECK (
                         length(slug) BETWEEN 1 AND 24
                         AND slug NOT GLOB '*[^a-z0-9_-]*'
                         AND instr(slug, '__') = 0
                     ),
    name             TEXT NOT NULL,
    transport        TEXT NOT NULL CHECK (transport IN ('http', 'stdio', 'builtin')),
    url              TEXT,
    network_scope    TEXT NOT NULL DEFAULT 'loopback'
                     CHECK (network_scope IN ('loopback', 'private', 'public')),
    auth_secret_id   TEXT REFERENCES secrets (id) ON DELETE SET NULL,
    headers          TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(headers)),
    -- stdio: key of [mcp.stdio.<key>] in kigi.toml; builtin: 'search'.
    config_key       TEXT UNIQUE,
    enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    source           TEXT NOT NULL DEFAULT 'admin' CHECK (source IN ('admin', 'config', 'builtin')),
    tool_timeout_ms  INTEGER NOT NULL DEFAULT 60000 CHECK (tool_timeout_ms > 0),
    status           TEXT,
    last_error       TEXT,
    last_synced_at   INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    CHECK (transport <> 'http' OR url IS NOT NULL),
    CHECK (transport = 'http' OR url IS NULL),
    CHECK (transport <> 'stdio' OR (source = 'config' AND config_key IS NOT NULL))
) STRICT;

CREATE TABLE mcp_tools (
    server_id        TEXT NOT NULL REFERENCES mcp_servers (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    title            TEXT,
    description      TEXT NOT NULL DEFAULT '',
    input_schema     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(input_schema)),
    annotations      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(annotations)),
    -- Hex BLAKE3 of the canonical definition. A tool is usable only while
    -- approved_hash = definition_hash (rug-pull protection).
    definition_hash  TEXT NOT NULL,
    approved_hash    TEXT,
    approved_by      TEXT REFERENCES users (id) ON DELETE SET NULL,
    approved_at      INTEGER,
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    auto_run         INTEGER NOT NULL DEFAULT 0 CHECK (auto_run IN (0, 1)),
    first_seen_at    INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    PRIMARY KEY (server_id, name)
) STRICT;

-- Which policies may use which MCP servers (and which tools on them).
CREATE TABLE mcp_access (
    server_id      TEXT NOT NULL REFERENCES mcp_servers (id) ON DELETE CASCADE,
    policy_id      TEXT NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    allowed_tools  TEXT NOT NULL DEFAULT '["*"]' CHECK (json_valid(allowed_tools)),
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (server_id, policy_id)
) STRICT;
CREATE INDEX mcp_access_policy ON mcp_access (policy_id);

-- Append-only audit log. entry_hash = BLAKE3(prev_hash || canonical row);
-- pq_sig is an ML-DSA-65 signature over entry_hash. No foreign keys: audit
-- rows outlive the users and keys they mention.
CREATE TABLE audit_log (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                INTEGER NOT NULL,
    actor_type        TEXT NOT NULL CHECK (actor_type IN ('user', 'api_key', 'system', 'anonymous')),
    actor_user_id     TEXT,
    actor_api_key_id  TEXT,
    action            TEXT NOT NULL,
    target_type       TEXT,
    target_id         TEXT,
    outcome           TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    ip                TEXT,
    request_id        TEXT,
    details           TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(details)),
    prev_hash         BLOB CHECK (prev_hash IS NULL OR length(prev_hash) = 32),
    entry_hash        BLOB CHECK (entry_hash IS NULL OR length(entry_hash) = 32),
    pq_sig            BLOB,
    pq_key_id         TEXT
) STRICT;
CREATE INDEX audit_log_action ON audit_log (action, id);
CREATE INDEX audit_log_actor ON audit_log (actor_user_id, id);

-- Hash columns are written once, in the inserting transaction; afterwards
-- rows are immutable.
CREATE TRIGGER audit_log_immutable
BEFORE UPDATE ON audit_log
WHEN OLD.entry_hash IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'audit_log rows are immutable');
END;
