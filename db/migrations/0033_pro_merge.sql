-- Fusion (0.7 + Pro 0.4.12): tables/columns the Pro code paths expect that the
-- local schema never created. Additive only: no existing column is changed.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ── Pro-only tables ──
CREATE TABLE IF NOT EXISTS pending_scope (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','dismissed')),
    hits        INT NOT NULL DEFAULT 1,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at  TIMESTAMPTZ,
    UNIQUE (task_id, kind, value)
);

CREATE TABLE IF NOT EXISTS skill_categories (
    skill      TEXT PRIMARY KEY,
    category   TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS skill_docs (
    id         BIGSERIAL PRIMARY KEY,
    skill      TEXT NOT NULL,
    path       TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'reference',
    content    TEXT NOT NULL DEFAULT '',
    mtime      BIGINT NOT NULL DEFAULT 0,
    size       BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (skill, path)
);

CREATE TABLE IF NOT EXISTS kb_entry_meta (
    code       TEXT PRIMARY KEY,
    polarity   TEXT NOT NULL DEFAULT '',
    category   TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS finding_surface_overrides (
    vulnclass  TEXT PRIMARY KEY,
    surface    TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS finding_checks (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'verify' CHECK (kind IN ('verify','retest')),
    conversation_id BIGINT UNIQUE REFERENCES conversations(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','stopped')),
    verdict TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','verified','false_positive','inconclusive')),
    snapshot JSONB NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_finding_checks_history ON finding_checks(finding_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_checks_active ON finding_checks(finding_id)
    WHERE status IN ('pending','running');

CREATE TABLE IF NOT EXISTS sessions (
    id                BIGSERIAL PRIMARY KEY,
    kind              TEXT NOT NULL,
    host_asset_id     BIGINT,
    url               TEXT NOT NULL DEFAULT '',
    secret            TEXT NOT NULL DEFAULT '',
    lang              TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'alive' CHECK(status IN ('alive','dead')),
    created_by_task   BIGINT,
    created_by_intent BIGINT,
    last_beat         TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    name              TEXT NOT NULL DEFAULT '',
    remark            TEXT NOT NULL DEFAULT '',
    method            TEXT NOT NULL DEFAULT 'POST',
    cmd_param         TEXT NOT NULL DEFAULT '',
    encoding          TEXT NOT NULL DEFAULT 'auto',
    target_os         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_task ON sessions(created_by_task);
CREATE INDEX IF NOT EXISTS idx_sessions_kind ON sessions(kind);

CREATE TABLE IF NOT EXISTS webshell_commands (
    id          BIGSERIAL PRIMARY KEY,
    session_id  BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    command     TEXT NOT NULL,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    ms          INTEGER NOT NULL DEFAULT 0,
    ok          BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ws_cmd_session ON webshell_commands(session_id, id DESC);

CREATE TABLE IF NOT EXISTS credentials (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL,
    host_asset_id BIGINT,
    username      TEXT NOT NULL DEFAULT '',
    cred_type     TEXT NOT NULL CHECK(cred_type IN
        ('password','hash_nt','hash_lm','hash_sha1','ticket','ssh_key','token')),
    secret        TEXT NOT NULL DEFAULT '',
    domain        TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT '',
    verified      BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_credentials_task ON credentials(task_id);

CREATE TABLE IF NOT EXISTS tunnels (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL DEFAULT 0,
    kind           TEXT NOT NULL CHECK(kind IN ('socks','portfwd')),
    adapter        TEXT NOT NULL DEFAULT 'chisel',
    listen_host    TEXT NOT NULL DEFAULT '',
    listen_port    INT  NOT NULL DEFAULT 0,
    target_host    TEXT NOT NULL DEFAULT '',
    target_port    INT  NOT NULL DEFAULT 0,
    via_session_id BIGINT NOT NULL DEFAULT 0,
    remote_pid     INT  NOT NULL DEFAULT 0,
    deploy_params  JSONB NOT NULL DEFAULT '{}',
    state          TEXT NOT NULL DEFAULT 'deploying'
                   CHECK(state IN ('deploying','alive','error','stopped')),
    last_check     TIMESTAMPTZ NOT NULL DEFAULT now(),
    error          TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tunnels_task ON tunnels(task_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_state ON tunnels(state);

CREATE TABLE IF NOT EXISTS vps_hosts (
  id              BIGSERIAL PRIMARY KEY,
  kind            TEXT NOT NULL DEFAULT 'ssh',
  label           TEXT NOT NULL DEFAULT '',
  host            TEXT NOT NULL,
  port            INT  NOT NULL DEFAULT 22,
  user_name       TEXT NOT NULL DEFAULT 'root',
  ssh_key         TEXT NOT NULL DEFAULT '',
  ssh_password    TEXT NOT NULL DEFAULT '',
  key_path        TEXT NOT NULL DEFAULT '',
  note            TEXT NOT NULL DEFAULT '',
  prefer_callback BOOLEAN NOT NULL DEFAULT FALSE,
  enabled         BOOLEAN NOT NULL DEFAULT TRUE,
  last_check_at   TIMESTAMPTZ NOT NULL DEFAULT '1970-01-01 00:00:00+00',
  last_check_ok   BOOLEAN NOT NULL DEFAULT FALSE,
  last_check_msg  TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  socks_user      TEXT NOT NULL DEFAULT '',
  socks_password  TEXT NOT NULL DEFAULT '',
  prefer_egress   BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_vps_hosts_enabled ON vps_hosts(enabled, prefer_callback);

CREATE TABLE IF NOT EXISTS c2_listeners (
  id              BIGSERIAL PRIMARY KEY,
  name            TEXT NOT NULL DEFAULT '',
  kind            TEXT NOT NULL CHECK (kind IN ('http_beacon','tcp_reverse')),
  bind_host       TEXT NOT NULL DEFAULT '127.0.0.1',
  bind_port       INT  NOT NULL CHECK (bind_port BETWEEN 1 AND 65535),
  path            TEXT NOT NULL DEFAULT '/updates/check',
  encryption_key  TEXT NOT NULL DEFAULT '',
  implant_token   TEXT NOT NULL DEFAULT '',
  envelope        TEXT NOT NULL DEFAULT 'auto' CHECK (envelope IN ('auto','gcm','cbc-hmac')),
  status          TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','running','error')),
  remark          TEXT NOT NULL DEFAULT '',
  last_error      TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at      TIMESTAMPTZ,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_listeners_status ON c2_listeners(status, id);

CREATE TABLE IF NOT EXISTS c2_sessions (
  id              BIGSERIAL PRIMARY KEY,
  listener_id     BIGINT NOT NULL REFERENCES c2_listeners(id) ON DELETE CASCADE,
  implant_uuid    TEXT NOT NULL,
  hostname        TEXT NOT NULL DEFAULT '',
  username        TEXT NOT NULL DEFAULT '',
  os              TEXT NOT NULL DEFAULT '',
  arch            TEXT NOT NULL DEFAULT '',
  pid             INT  NOT NULL DEFAULT 0,
  process_name    TEXT NOT NULL DEFAULT '',
  is_admin        BOOLEAN NOT NULL DEFAULT FALSE,
  internal_ip     TEXT NOT NULL DEFAULT '',
  external_ip     TEXT NOT NULL DEFAULT '',
  user_agent      TEXT NOT NULL DEFAULT '',
  sleep_seconds   INT  NOT NULL DEFAULT 5,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','dead','killed')),
  note            TEXT NOT NULL DEFAULT '',
  first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_check_in   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (listener_id, implant_uuid)
);
CREATE INDEX IF NOT EXISTS idx_c2_sessions_listener ON c2_sessions(listener_id, last_check_in DESC);
CREATE INDEX IF NOT EXISTS idx_c2_sessions_status ON c2_sessions(status, last_check_in DESC);

CREATE TABLE IF NOT EXISTS c2_tasks (
  id              BIGSERIAL PRIMARY KEY,
  session_id      BIGINT NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  task_type       TEXT NOT NULL DEFAULT 'shell',
  payload         JSONB NOT NULL DEFAULT '{}',
  status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','sent','running','success','failed','cancelled','blocked','awaiting_approval')),
  result_text     TEXT NOT NULL DEFAULT '',
  error           TEXT NOT NULL DEFAULT '',
  source          TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','ai')),
  approval_status TEXT NOT NULL DEFAULT '' CHECK (approval_status IN ('','pending','approved','rejected')),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at         TIMESTAMPTZ,
  completed_at    TIMESTAMPTZ,
  duration_ms     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_session ON c2_tasks(session_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_status ON c2_tasks(status, id);

CREATE TABLE IF NOT EXISTS c2_events (
  id          BIGSERIAL PRIMARY KEY,
  level       TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info','warn','critical')),
  category    TEXT NOT NULL DEFAULT 'listener' CHECK (category IN ('listener','session','task','payload','opsec')),
  listener_id BIGINT,
  session_id  BIGINT,
  task_id     BIGINT,
  message     TEXT NOT NULL DEFAULT '',
  data        JSONB NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_events_recent ON c2_events(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_c2_events_session ON c2_events(session_id, id DESC);

CREATE TABLE IF NOT EXISTS c2_files (
  id          BIGSERIAL PRIMARY KEY,
  session_id  BIGINT NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  task_id     BIGINT,
  direction   TEXT NOT NULL CHECK (direction IN ('upload','download')),
  remote_path TEXT NOT NULL DEFAULT '',
  local_path  TEXT NOT NULL DEFAULT '',
  size_bytes  BIGINT NOT NULL DEFAULT 0,
  sha256      TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_files_session ON c2_files(session_id, id DESC);

CREATE TABLE IF NOT EXISTS egress_proxies (
  id          BIGSERIAL PRIMARY KEY,
  name        TEXT NOT NULL,
  url         TEXT NOT NULL DEFAULT '',
  note        TEXT NOT NULL DEFAULT '',
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_egress_proxies_url ON egress_proxies(url) WHERE url <> '';

CREATE TABLE IF NOT EXISTS honeypot_hostkeys (
  fingerprint TEXT NOT NULL,
  ip          TEXT NOT NULL,
  port        INTEGER NOT NULL DEFAULT 22,
  key_type    TEXT NOT NULL DEFAULT '',
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (fingerprint, ip)
);

CREATE INDEX IF NOT EXISTS idx_skill_docs_skill ON skill_docs(skill);
CREATE INDEX IF NOT EXISTS idx_skill_docs_trgm ON skill_docs USING gin (content gin_trgm_ops);

-- Pro 的自定义 armor 预设（按 name/text 存文本），与本地 0.7 的逐层升级 preset
-- (armor_presets: layer/name/content) 分表，互不覆盖。
CREATE TABLE IF NOT EXISTS armor_text_presets (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    text       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Pro columns missing from local tables ──
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS llm_profile_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS agent_llm_overrides JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS agent_armor_overrides JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS armor_override BOOLEAN;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS remark TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS worker_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS remark TEXT NOT NULL DEFAULT '';
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS worker_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS task_id BIGINT;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS webshell_session_id BIGINT;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS c2_session_id BIGINT;
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS builtin BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS reproduction JSONB;
ALTER TABLE finding_traffic_bindings ADD COLUMN IF NOT EXISTS step_index INTEGER;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS honeypot_score REAL NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS honeypot_evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS honeypot_state TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS authenticity_score REAL NOT NULL DEFAULT 0;
