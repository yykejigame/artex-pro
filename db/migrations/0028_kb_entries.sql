-- Arsenal knowledge base (local custom): cross-target ammo reuse. Entries are
-- auto-backfilled when a finding is confirmed or a retest reproduces, and can
-- be written by hand. hit_count/used_on are reuse bookkeeping — a merge
-- (ON CONFLICT) never resets them.
CREATE TABLE IF NOT EXISTS kb_entries (
    code          TEXT PRIMARY KEY,      -- stable slug: <vulnclass>-<slug(name)> or cve:<id>
    type          TEXT NOT NULL CHECK (type IN ('ammo','playbook','negative')),
    category      TEXT NOT NULL DEFAULT '',
    title         TEXT NOT NULL,
    body_md       TEXT NOT NULL DEFAULT '',
    poc_ref       TEXT NOT NULL DEFAULT '',
    engagement    TEXT NOT NULL DEFAULT '',
    asset_target  TEXT NOT NULL DEFAULT '',
    verified      BOOLEAN NOT NULL DEFAULT false,
    verified_note TEXT NOT NULL DEFAULT '',
    hit_count     INT NOT NULL DEFAULT 0,
    used_on       TEXT[] NOT NULL DEFAULT '{}',
    source_finding_id BIGINT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_kb_type ON kb_entries(type, verified, hit_count DESC);
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS search tsvector
    GENERATED ALWAYS AS (to_tsvector('simple', code || ' ' || category || ' ' || title || ' ' || body_md)) STORED;
CREATE INDEX IF NOT EXISTS idx_kb_fts ON kb_entries USING GIN(search);
