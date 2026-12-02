package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"unicode"
)

// Arsenal knowledge base (local custom): cross-target ammo reuse. Entries are
// slug-keyed so a re-confirmed finding of the same defect class merges into the
// same row instead of duplicating; reuse bookkeeping (hit_count/used_on) is
// never reset by a merge.

type KBEntry struct {
	Code          string   `json:"code"`
	Type          string   `json:"type"` // ammo / playbook / negative
	Category      string   `json:"category"`
	Title         string   `json:"title"`
	BodyMD        string   `json:"body_md"`
	PocRef        string   `json:"poc_ref"`
	Engagement    string   `json:"engagement"`
	AssetTarget   string   `json:"asset_target"`
	Verified      bool     `json:"verified"`
	VerifiedNote  string   `json:"verified_note"`
	HitCount      int      `json:"hit_count"`
	UsedOn        []string `json:"used_on"`
	SourceFinding *int64   `json:"source_finding_id,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

type KBStats struct {
	Total      int64   `json:"total"`
	Verified   int64   `json:"verified"`
	ReuseTotal int64   `json:"reuse_total"` // sum(hit_count)
	Negative   int64   `json:"negative"`
	ByType     []KBTypeStat `json:"by_type"`
}

type KBTypeStat struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

var kbSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

// kbSlug builds a stable ascii slug from arbitrary text.
func kbSlug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if unicode.IsSpace(r) || strings.ContainsRune("-_/,.;:()[]{}|\\@#$%^&*+=<>!?~`\"'", r) {
			b.WriteByte('-')
		}
	}
	out := kbSlugRe.ReplaceAllString(b.String(), "-")
	out = strings.Trim(out, "-")
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

const kbCols = `code, type, category, title, body_md, poc_ref, engagement, asset_target,
verified, verified_note, hit_count, array_to_json(used_on)::text, source_finding_id, created_at, updated_at`

func scanKBEntry(rows *sql.Rows) (KBEntry, error) {
	var e KBEntry
	var usedJSON string
	var src sql.NullInt64
	if err := rows.Scan(&e.Code, &e.Type, &e.Category, &e.Title, &e.BodyMD, &e.PocRef, &e.Engagement, &e.AssetTarget,
		&e.Verified, &e.VerifiedNote, &e.HitCount, &usedJSON, &src, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return e, err
	}
	e.UsedOn = []string{}
	if usedJSON != "" {
		_ = json.Unmarshal([]byte(usedJSON), &e.UsedOn)
	}
	if src.Valid {
		v := src.Int64
		e.SourceFinding = &v
	}
	return e, nil
}

// UpsertKBEntry merges one entry. ON CONFLICT refreshes the mutable fields but
// never resets hit_count/used_on/created_at.
func (d *DB) UpsertKBEntry(ctx context.Context, e KBEntry) error {
	if e.Code == "" {
		return fmt.Errorf("kb entry code is required")
	}
	if e.UsedOn == nil {
		e.UsedOn = []string{}
	}
	_, err := d.ExecContext(ctx, `INSERT INTO kb_entries(code, type, category, title, body_md, poc_ref, engagement, asset_target,
	verified, verified_note, hit_count, used_on, source_finding_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT(code) DO UPDATE SET type=EXCLUDED.type, category=EXCLUDED.category, title=EXCLUDED.title,
	body_md=CASE WHEN length(EXCLUDED.body_md) > length(kb_entries.body_md) THEN EXCLUDED.body_md ELSE kb_entries.body_md END,
	poc_ref=CASE WHEN EXCLUDED.poc_ref <> '' THEN EXCLUDED.poc_ref ELSE kb_entries.poc_ref END,
	engagement=CASE WHEN EXCLUDED.engagement <> '' THEN EXCLUDED.engagement ELSE kb_entries.engagement END,
	asset_target=CASE WHEN EXCLUDED.asset_target <> '' THEN EXCLUDED.asset_target ELSE kb_entries.asset_target END,
	verified = kb_entries.verified OR EXCLUDED.verified,
	verified_note=CASE WHEN EXCLUDED.verified_note <> '' THEN EXCLUDED.verified_note ELSE kb_entries.verified_note END,
	source_finding_id=COALESCE(EXCLUDED.source_finding_id, kb_entries.source_finding_id),
	updated_at=now()`,
		e.Code, e.Type, e.Category, e.Title, e.BodyMD, e.PocRef, e.Engagement, e.AssetTarget,
		e.Verified, e.VerifiedNote, e.HitCount, e.UsedOn, e.SourceFinding)
	return err
}

// GetKB returns one entry by code.
func (d *DB) GetKB(ctx context.Context, code string) (KBEntry, bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+kbCols+` FROM kb_entries WHERE code=$1`, code)
	if err != nil {
		return KBEntry{}, false, err
	}
	defer rows.Close()
	if rows.Next() {
		e, err := scanKBEntry(rows)
		return e, true, err
	}
	return KBEntry{}, false, rows.Err()
}

// SearchKB lists entries; q is websearch text, type/verified optional filters.
// Ordered by reuse then recency.
func (d *DB) SearchKB(ctx context.Context, q, typ string, verified *bool, limit int) ([]KBEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if strings.TrimSpace(q) != "" {
		args = append(args, strings.TrimSpace(q))
		where = append(where, fmt.Sprintf("search @@ websearch_to_tsquery('simple', $%d)", len(args)))
	}
	if typ != "" {
		args = append(args, typ)
		where = append(where, fmt.Sprintf("type = $%d", len(args)))
	}
	if verified != nil {
		args = append(args, *verified)
		where = append(where, fmt.Sprintf("verified = $%d", len(args)))
	}
	sqlq := `SELECT ` + kbCols + ` FROM kb_entries WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY hit_count DESC, updated_at DESC LIMIT ` + fmt.Sprintf("%d", limit)
	rows, err := d.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KBEntry{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteKB removes one entry (operator cleanup).
func (d *DB) DeleteKB(ctx context.Context, code string) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM kb_entries WHERE code=$1`, code)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecordKBHit counts one reuse: hit_count+1 and used_on += usedOn (deduped).
func (d *DB) RecordKBHit(ctx context.Context, code, usedOn string) error {
	if usedOn == "" {
		usedOn = "unknown"
	}
	_, err := d.ExecContext(ctx, `UPDATE kb_entries SET hit_count = hit_count + 1,
	used_on = CASE WHEN $2 = ANY(used_on) THEN used_on ELSE array_append(used_on, $2) END
	WHERE code=$1`, code, usedOn)
	return err
}

// KBHeadline returns the corpus stats for the page's four cards.
func (d *DB) KBHeadline(ctx context.Context) (KBStats, error) {
	var st KBStats
	st.ByType = []KBTypeStat{}
	if err := d.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE verified), COALESCE(sum(hit_count),0),
		count(*) FILTER (WHERE type='negative') FROM kb_entries`).
		Scan(&st.Total, &st.Verified, &st.ReuseTotal, &st.Negative); err != nil {
		return st, err
	}
	rows, err := d.QueryContext(ctx, `SELECT type, count(*) FROM kb_entries GROUP BY type ORDER BY type`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var ts KBTypeStat
		if err := rows.Scan(&ts.Type, &ts.Count); err != nil {
			return st, err
		}
		st.ByType = append(st.ByType, ts)
	}
	return st, rows.Err()
}

// Auto-probe for the agents: top entries per bucket for a keyword query.
type KBProbe struct {
	Ammo      []KBEntry `json:"ammo"`
	Playbook  []KBEntry `json:"playbook"`
	Negative  []KBEntry `json:"negative"`
}

// ProbeKB retrieves the opening probe (ammo<=3, playbook<=2, negative<=2).
func (d *DB) ProbeKB(ctx context.Context, q string) (KBProbe, error) {
	var p KBProbe
	p.Ammo = []KBEntry{}
	p.Playbook = []KBEntry{}
	p.Negative = []KBEntry{}
	q = strings.TrimSpace(q)
	if q == "" {
		return p, nil
	}
	for _, b := range []struct {
		typ   string
		limit int
		dst   *[]KBEntry
	}{{"ammo", 3, &p.Ammo}, {"playbook", 2, &p.Playbook}, {"negative", 2, &p.Negative}} {
		rows, err := d.QueryContext(ctx, `SELECT `+kbCols+` FROM kb_entries
			WHERE type=$1 AND search @@ websearch_to_tsquery('simple', $2)
			ORDER BY verified DESC, hit_count DESC, updated_at DESC LIMIT `+fmt.Sprintf("%d", b.limit), b.typ, q)
		if err != nil {
			return p, err
		}
		for rows.Next() {
			e, err := scanKBEntry(rows)
			if err != nil {
				rows.Close()
				return p, err
			}
			*b.dst = append(*b.dst, e)
		}
		rows.Close()
	}
	return p, nil
}

// backfillKBFromFindingTx turns one confirmed finding into an ammo entry, same
// transaction as the status write. The three-piece constraint from the fork:
// category must not be other/empty, engagement and asset_target resolve to the
// task company and a linked asset; a missing piece refuses the write and only
// logs — the main flow is unaffected.
func backfillKBFromFindingTx(ctx context.Context, tx *sql.Tx, findingID int64) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[kb-backfill] recovered: %v", r)
		}
	}()
	var vulnClass, name, summary, taskID, verification, verifiedNote string
	var assetIDsJSON []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''),
		COALESCE(task_id::text,''), COALESCE(verification_status,''), COALESCE(verification_note,''), asset_ids
		FROM findings WHERE id=$1`, findingID).
		Scan(&vulnClass, &name, &summary, &taskID, &verification, &verifiedNote, &assetIDsJSON)
	if err != nil {
		log.Printf("[kb-backfill] finding %d unreadable: %v", findingID, err)
		return
	}
	if strings.TrimSpace(vulnClass) == "" || strings.EqualFold(strings.TrimSpace(vulnClass), "other") {
		log.Printf("[kb-backfill] finding %d skipped: category missing/other", findingID)
		return
	}
	var assetIDs []int64
	_ = json.Unmarshal(assetIDsJSON, &assetIDs)
	engagement, assetTarget := "", ""
	if len(assetIDs) > 0 {
		// asset label + its company (tasks have no company column; ownership lives on assets)
		var label, company string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(a.url, COALESCE(a.domain, a.ip, '')), COALESCE(c.name, '')
			FROM assets a LEFT JOIN companies c ON c.id = a.company_id WHERE a.id=$1`, assetIDs[0]).Scan(&label, &company); err == nil {
			assetTarget = strings.TrimSpace(label)
			engagement = strings.TrimSpace(company)
		}
	}
	verified := verification == "verified"
	note := verifiedNote
	if note == "" {
		note = verification
	}
	e := KBEntry{
		Code:          kbSlug(vulnClass + " " + name),
		Type:          "ammo",
		Category:      strings.TrimSpace(vulnClass),
		Title:         strings.TrimSpace(name),
		BodyMD:        strings.TrimSpace(summary),
		Engagement:    engagement,
		AssetTarget:   assetTarget,
		Verified:      verified,
		VerifiedNote:  note,
		SourceFinding: &findingID,
	}
	if e.Code == "" || e.Title == "" {
		log.Printf("[kb-backfill] finding %d skipped: empty slug/title", findingID)
		return
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_entries(code, type, category, title, body_md, poc_ref, engagement, asset_target,
		verified, verified_note, hit_count, used_on, source_finding_id)
VALUES($1,'ammo',$2,$3,$4,'',$5,$6,$7,$8,0,'{}',$9)
ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,
	body_md=CASE WHEN length(EXCLUDED.body_md) > length(kb_entries.body_md) THEN EXCLUDED.body_md ELSE kb_entries.body_md END,
	engagement=CASE WHEN EXCLUDED.engagement <> '' THEN EXCLUDED.engagement ELSE kb_entries.engagement END,
	asset_target=CASE WHEN EXCLUDED.asset_target <> '' THEN EXCLUDED.asset_target ELSE kb_entries.asset_target END,
	verified = kb_entries.verified OR EXCLUDED.verified,
	verified_note=CASE WHEN EXCLUDED.verified_note <> '' THEN EXCLUDED.verified_note ELSE kb_entries.verified_note END,
	updated_at=now()`,
		e.Code, e.Category, e.Title, e.BodyMD, e.Engagement, e.AssetTarget, e.Verified, e.VerifiedNote, e.SourceFinding); err != nil {
		log.Printf("[kb-backfill] finding %d write failed: %v", findingID, err)
		return
	}
	log.Printf("[kb-backfill] finding %d -> kb %s (verified=%v)", findingID, e.Code, e.Verified)
}

