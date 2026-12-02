-- Lateral-movement ledgers (local custom): authorized-task inventories. The
-- worker registers shells it lands and persistence it plants on in-scope
-- targets; the operator sees status and cleanup state. References only —
-- never plaintext credentials (those live in the encrypted task credentials).
CREATE TABLE IF NOT EXISTS shells (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    host       TEXT NOT NULL DEFAULT '',
    username   TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'webshell' CHECK (kind IN ('webshell','ssh','session','other')),
    conn_ref   TEXT NOT NULL DEFAULT '',   -- URL / connection reference (no secrets)
    status     TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('alive','dead','unknown')),
    last_check TIMESTAMPTZ,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_shells_task ON shells(task_id, status);

CREATE TABLE IF NOT EXISTS persistences (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT 'other' CHECK (kind IN ('crontab','systemd','authorized_keys','webshell','registry','startup','other')),
    path        TEXT NOT NULL DEFAULT '',  -- where it lives on the target
    payload_ref TEXT NOT NULL DEFAULT '',  -- reference to what was planted (no secrets)
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed','unknown')),
    last_seen   TIMESTAMPTZ,
    removed_at  TIMESTAMPTZ,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_persist_task ON persistences(task_id, status);
