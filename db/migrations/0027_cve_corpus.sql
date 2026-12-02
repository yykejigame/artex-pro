-- CVE corpus (local custom): offline, local search over the public CVEProject/cvelistV5
-- dump (CC0). Descriptions and reference links only — no exploit code. Populated by
-- cmd/cveimport or POST /api/cve/update; the server never fetches the network itself.
CREATE TABLE IF NOT EXISTS cve_corpus (
    cve_id      TEXT PRIMARY KEY,          -- CVE-2026-86259
    year        INT NOT NULL,
    vendor      TEXT NOT NULL DEFAULT '',
    product     TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    refs        TEXT[] NOT NULL DEFAULT '{}',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cve_year ON cve_corpus(year);
CREATE INDEX IF NOT EXISTS idx_cve_vendor_product ON cve_corpus(vendor, product);
ALTER TABLE cve_corpus ADD COLUMN IF NOT EXISTS search tsvector
    GENERATED ALWAYS AS (to_tsvector('english', cve_id || ' ' || vendor || ' ' || product || ' ' || description)) STORED;
CREATE INDEX IF NOT EXISTS idx_cve_fts ON cve_corpus USING GIN(search);
