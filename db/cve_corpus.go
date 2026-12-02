package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CVE corpus (local custom): read/write access to the offline cvelistV5 dump.
// Purely local data — the server never contacts the network; population happens
// through cmd/cveimport or POST /api/cve/update (which shells the same importer
// at a repo directory the operator maintains).

// CVESpec is one corpus row.
type CVESpec struct {
	CVEID       string   `json:"cve_id"`
	Year        int      `json:"year"`
	Vendor      string   `json:"vendor"`
	Product     string   `json:"product"`
	Description string   `json:"description"`
	Refs        []string `json:"refs"`
}

// CVEYearStat is the per-year corpus size for the year chips.
type CVEYearStat struct {
	Year  int   `json:"year"`
	Count int64 `json:"count"`
}

// CVEStats is the corpus headline: totals, per-year counts, freshness.
type CVEStats struct {
	Total      int64         `json:"total"`
	UpdatedAt  string        `json:"updated_at"`
	YearCounts []CVEYearStat `json:"year_counts"`
}

func cveYearOf(id string) int {
	if len(id) >= 11 && strings.HasPrefix(id, "CVE-") {
		var year int
		if _, err := fmt.Sscanf(id[4:8], "%d", &year); err == nil && year >= 1999 && year <= 2100 {
			return year
		}
	}
	return 0
}

// UpsertCVESpecs batch-inserts corpus rows idempotently; it never resets
// anything (the corpus is a derived cache, so a plain merge is fine).
func (d *DB) UpsertCVESpecs(ctx context.Context, specs []CVESpec) (int64, error) {
	if len(specs) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO cve_corpus(cve_id, year, vendor, product, description, refs, updated_at)
VALUES($1,$2,$3,$4,$5,$6,now())
ON CONFLICT(cve_id) DO UPDATE SET year=EXCLUDED.year, vendor=EXCLUDED.vendor, product=EXCLUDED.product,
  description=EXCLUDED.description, refs=EXCLUDED.refs, updated_at=now()`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var n int64
	for _, s := range specs {
		if s.CVEID == "" {
			continue
		}
		if s.Year == 0 {
			s.Year = cveYearOf(s.CVEID)
		}
		if s.Refs == nil {
			s.Refs = []string{}
		}
		res, err := stmt.ExecContext(ctx, s.CVEID, s.Year, s.Vendor, s.Product, s.Description, s.Refs)
		if err != nil {
			return n, err
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			n += aff
		}
	}
	return n, tx.Commit()
}

// SearchCVEs runs the offline full-text lookup. q uses Postgres websearch syntax
// (PAN-OS, "command injection", Struts2 -loud). Empty q lists newest ids.
func (d *DB) SearchCVEs(ctx context.Context, q, vendor string, year, limit int) ([]CVESpec, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	q = strings.TrimSpace(q)
	where := []string{"1=1"}
	args := []any{}
	rank := ""
	if q != "" {
		args = append(args, q)
		where = append(where, fmt.Sprintf("search @@ websearch_to_tsquery('english', $%d)", len(args)))
		rank = fmt.Sprintf("ts_rank(search, websearch_to_tsquery('english', $%d)) DESC NULLS LAST, ", len(args))
	}
	if strings.TrimSpace(vendor) != "" {
		args = append(args, "%"+strings.ToLower(strings.TrimSpace(vendor))+"%")
		where = append(where, fmt.Sprintf("lower(vendor) LIKE $%d", len(args)))
	}
	if year > 0 {
		args = append(args, year)
		where = append(where, fmt.Sprintf("year = $%d", len(args)))
	}
	sqlq := `SELECT cve_id, year, vendor, product, description, array_to_json(refs)::text FROM cve_corpus WHERE ` +
		strings.Join(where, " AND ") + ` ORDER BY ` + rank + `cve_id DESC LIMIT ` + fmt.Sprintf("%d", limit)
	rows, err := d.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVESpec{}
	for rows.Next() {
		var s CVESpec
		var refsJSON string
		if err := rows.Scan(&s.CVEID, &s.Year, &s.Vendor, &s.Product, &s.Description, &refsJSON); err != nil {
			return nil, err
		}
		s.Refs = []string{}
		if refsJSON != "" {
			_ = json.Unmarshal([]byte(refsJSON), &s.Refs)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// CVEYearStats returns the headline for the corpus page and tool.
func (d *DB) CVEYearStats(ctx context.Context) (CVEStats, error) {
	var st CVEStats
	st.YearCounts = []CVEYearStat{}
	var updated sql.NullTime
	if err := d.QueryRowContext(ctx, `SELECT count(*), max(updated_at) FROM cve_corpus`).Scan(&st.Total, &updated); err != nil {
		return st, err
	}
	if updated.Valid {
		st.UpdatedAt = updated.Time.Format(time.RFC3339)
	}
	rows, err := d.QueryContext(ctx, `SELECT year, count(*) FROM cve_corpus GROUP BY year ORDER BY year`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var ys CVEYearStat
		if err := rows.Scan(&ys.Year, &ys.Count); err != nil {
			return st, err
		}
		st.YearCounts = append(st.YearCounts, ys)
	}
	return st, rows.Err()
}
