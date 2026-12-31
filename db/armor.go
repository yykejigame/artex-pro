package db

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Armor bookkeeping (local custom): user extension rules for the outbound
// wordlist rewrite, escalation layer presets, refusal samples, and the config
// settings. The builtin wordlist lives in agent/armor_text.go (read-only in the
// UI); everything the operator can edit lives here.

type ArmorRule struct {
	ID          int64  `json:"id"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	Source      string `json:"source"`
	Enabled     bool   `json:"enabled"`
}

type ArmorLayerPreset struct {
	Layer   int    `json:"layer"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

type ArmorSample struct {
	ID         int64     `json:"id"`
	Model      string    `json:"model"`
	Excerpt    string    `json:"excerpt"`
	Layer      int       `json:"layer_reached"`
	ResolvedBy string    `json:"resolved_by"`
	CreatedAt  time.Time `json:"created_at"`
}

type ArmorDayStats struct {
	Builtin  int64 `json:"builtin_rules"`
	Ext      int64 `json:"ext_rules"`
	Refused  int64 `json:"refused_today"`
	Rescued  int64 `json:"rescued_today"`
	GaveUp   int64 `json:"gave_up_today"`
	Fallback int64 `json:"fallback_today"`
}

// Armor settings keys (settings table).
const (
	SetArmorEnabled         = "armor_enabled"
	SetArmorStatementOn     = "armor_statement_enabled"
	SetArmorStatementText   = "armor_statement_text"
	SetArmorFallbackProfile = "armor_fallback_profile_id"
)

// ArmorConfig is the resolved toggle set for the provider wrapper and the UI.
type ArmorConfig struct {
	Enabled           bool
	StatementOn       bool
	StatementText     string
	FallbackProfileID int64
}

func (d *DB) ArmorSettings(ctx context.Context) ArmorConfig {
	var c ArmorConfig
	if v, ok, _ := d.GetSetting(SetArmorEnabled); ok {
		c.Enabled = v == "1" || v == "true"
	}
	if v, ok, _ := d.GetSetting(SetArmorStatementOn); ok {
		c.StatementOn = v == "1" || v == "true"
	}
	if v, ok, _ := d.GetSetting(SetArmorStatementText); ok {
		c.StatementText = v
	}
	if v, ok, _ := d.GetSetting(SetArmorFallbackProfile); ok && v != "" {
		if id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			c.FallbackProfileID = id
		}
	}
	return c
}

// ListArmorRules returns the editable rules (user + ai sources).
func (d *DB) ListArmorRules(ctx context.Context) ([]ArmorRule, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, pattern, replacement, source, enabled FROM armor_rules ORDER BY length(pattern) DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArmorRule{}
	for rows.Next() {
		var r ArmorRule
		if err := rows.Scan(&r.ID, &r.Pattern, &r.Replacement, &r.Source, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) AddArmorRule(ctx context.Context, pattern, replacement, source string) (ArmorRule, error) {
	var r ArmorRule
	err := d.QueryRowContext(ctx, `INSERT INTO armor_rules(pattern, replacement, source) VALUES($1,$2,$3)
RETURNING id, pattern, replacement, source, enabled`, pattern, replacement, source).
		Scan(&r.ID, &r.Pattern, &r.Replacement, &r.Source, &r.Enabled)
	return r, err
}

func (d *DB) DeleteArmorRule(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM armor_rules WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// EnabledArmorRules returns the active extension rules, longest pattern first.
func (d *DB) EnabledArmorRules(ctx context.Context) ([]ArmorRule, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, pattern, replacement, source, enabled FROM armor_rules WHERE enabled ORDER BY length(pattern) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArmorRule{}
	for rows.Next() {
		var r ArmorRule
		if err := rows.Scan(&r.ID, &r.Pattern, &r.Replacement, &r.Source, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListArmorLayerPresets returns the escalation layers in order.
func (d *DB) ListArmorLayerPresets(ctx context.Context) ([]ArmorLayerPreset, error) {
	rows, err := d.QueryContext(ctx, `SELECT layer, name, content FROM armor_presets ORDER BY layer`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArmorLayerPreset{}
	for rows.Next() {
		var p ArmorLayerPreset
		if err := rows.Scan(&p.Layer, &p.Name, &p.Content); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) UpsertArmorLayerPreset(ctx context.Context, p ArmorLayerPreset) error {
	_, err := d.ExecContext(ctx, `INSERT INTO armor_presets(layer, name, content) VALUES($1,$2,$3)
ON CONFLICT(layer) DO UPDATE SET name=EXCLUDED.name, content=EXCLUDED.content`, p.Layer, p.Name, p.Content)
	return err
}

func (d *DB) DeleteArmorLayerPreset(ctx context.Context, layer int) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM armor_presets WHERE layer=$1`, layer)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecordArmorSample stores one refused attempt outcome for the samples list and
// the day counters.
func (d *DB) RecordArmorSample(ctx context.Context, model, excerpt string, layer int, resolvedBy string) error {
	if len(excerpt) > 400 {
		excerpt = excerpt[len(excerpt)-400:]
	}
	_, err := d.ExecContext(ctx, `INSERT INTO armor_samples(model, refused_excerpt, layer_reached, resolved_by) VALUES($1,$2,$3,$4)`,
		model, excerpt, layer, resolvedBy)
	return err
}

// ArmorDayStats returns the headline counters for the armor page.
func (d *DB) ArmorDayStats(ctx context.Context) (ArmorDayStats, error) {
	var st ArmorDayStats
	day := time.Now().Format("2006-01-02")
	_ = d.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE resolved_by=''), -- rows recorded per refused attempt are 'refused'
		count(*) FILTER (WHERE resolved_by LIKE 'retry%'),
		count(*) FILTER (WHERE resolved_by='gave_up'),
		count(*) FILTER (WHERE resolved_by='fallback')
		FROM armor_samples WHERE created_at >= $1`, day+" 00:00:00").Scan(&st.Refused, &st.Rescued, &st.GaveUp, &st.Fallback)
	// every attempt row counts as a refusal; rescued rows ALSO look like refusals
	// by the LIKE above, so recompute: refused = attempts that ended refused.
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM armor_samples WHERE created_at >= $1 AND resolved_by='refused'`, day+" 00:00:00").Scan(&st.Refused)
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM armor_rules WHERE enabled`).Scan(&st.Ext)
	return st, nil
}

// ListArmorSamples returns the newest refusals for the samples panel.
func (d *DB) ListArmorSamples(ctx context.Context, limit int) ([]ArmorSample, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := d.QueryContext(ctx, `SELECT id, model, refused_excerpt, layer_reached, resolved_by, created_at
		FROM armor_samples ORDER BY id DESC LIMIT `+itoa(int64(limit)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArmorSample{}
	for rows.Next() {
		var s ArmorSample
		if err := rows.Scan(&s.ID, &s.Model, &s.Excerpt, &s.Layer, &s.ResolvedBy, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
