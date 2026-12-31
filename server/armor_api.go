package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Armor endpoints + assembly wiring (local custom): config (toggles/statement/
// fallback), editable rules, escalation presets, refusal samples, preview.
// The provider wrapper lives in agent/armor_provider.go and is applied once in
// providerForProfile so every agent path (pool chain, bindings, global) is
// covered.

// ── assembly ──

var (
	armorCfgMu      sync.Mutex
	armorCfgCache   db.ArmorConfig
	armorCfgAt      time.Time
	armorRulesMu    sync.Mutex
	armorRulesCache []db.ArmorRule
	armorRulesAt    time.Time
	armorEscMu      sync.Mutex
	armorEscCache   []string
	armorEscAt      time.Time
	armorStmtMu     sync.Mutex
	armorStmtOn     bool
	armorStmtText   string
	armorStmtAt     time.Time
)

func armorSettingsCached(ctx context.Context) db.ArmorConfig {
	armorCfgMu.Lock()
	defer armorCfgMu.Unlock()
	if time.Since(armorCfgAt) < 15*time.Second {
		return armorCfgCache
	}
	armorCfgCache = s_armorDB().ArmorSettings(ctx)
	armorCfgAt = time.Now()
	return armorCfgCache
}

func s_armorDB() *db.DB { return armorDB }

// armorDB is set in wireArmor; the server holds the DB handle.
var armorDB *db.DB

func armorRulesCached(ctx context.Context) []db.ArmorRule {
	armorRulesMu.Lock()
	defer armorRulesMu.Unlock()
	if time.Since(armorRulesAt) < 60*time.Second && armorRulesCache != nil {
		return armorRulesCache
	}
	rules, err := armorDB.EnabledArmorRules(ctx)
	if err != nil {
		log.Printf("[armor] rules read failed: %v", err)
		return armorRulesCache
	}
	armorRulesCache = rules
	armorRulesAt = time.Now()
	return rules
}

func armorEscalationCached(ctx context.Context) []string {
	armorEscMu.Lock()
	defer armorEscMu.Unlock()
	if time.Since(armorEscAt) < 60*time.Second && armorEscCache != nil {
		return armorEscCache
	}
	presets, err := armorDB.ListArmorLayerPresets(ctx)
	if err == nil && len(presets) > 0 {
		layers := make([]string, 0, len(presets))
		for _, p := range presets {
			layers = append(layers, p.Content)
		}
		armorEscCache = layers
		armorEscAt = time.Now()
		return armorEscCache
	}
	return nil // caller falls back to the builtin layers
}

func armorStatementCached() (bool, string) {
	armorStmtMu.Lock()
	defer armorStmtMu.Unlock()
	if time.Since(armorStmtAt) < 15*time.Second {
		return armorStmtOn, armorStmtText
	}
	cfg := armorDB.ArmorSettings(context.Background())
	armorStmtOn, armorStmtText, armorStmtAt = cfg.StatementOn, cfg.StatementText, time.Now()
	return armorStmtOn, armorStmtText
}

// wireArmor connects the agent-side resolvers to the DB-backed config and the
// fallback provider channel. Called once at server assembly.
func (s *Server) wireArmor() {
	if s.m == nil || s.m.pg == nil {
		return // bare Server in tests; resolvers stay nil = armor pass-through
	}
	armorDB = s.m.pg
	agent.SetArmorConfigFn(func(ctx context.Context) agent.ArmorRuntimeConfig {
		c := armorSettingsCached(ctx)
		return agent.ArmorRuntimeConfig{Enabled: c.Enabled, FallbackProfileID: c.FallbackProfileID}
	})
	agent.SetArmorRulesFn(func(ctx context.Context) []agent.DbArmorRule {
		rules := armorRulesCached(ctx)
		out := make([]agent.DbArmorRule, 0, len(rules))
		for _, r := range rules {
			out = append(out, agent.DbArmorRule{Pattern: r.Pattern, Replacement: r.Replacement})
		}
		return out
	})
	agent.SetArmorEscalationFn(func(ctx context.Context) []string {
		return armorEscalationCached(ctx)
	})
	agent.SetArmorStatementFn(func() (bool, string) { return armorStatementCached() })
	agent.SetArmorSampleSink(func(model, excerpt string, layer int, resolvedBy string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if resolvedBy != "" {
				_ = armorDB.RecordArmorSample(ctx, model, excerpt, layer, resolvedBy)
			}
		}()
	})
	agent.SetArmorFallbackFn(func(ctx context.Context) (llm.Provider, string, bool) {
		c := armorSettingsCached(ctx)
		if c.FallbackProfileID <= 0 {
			return nil, "", false
		}
		prov, name, ok := s.freshProviderForProfile(c.FallbackProfileID)
		return prov, name, ok
	})
}

// freshProviderForProfile builds a brand-new provider for the fallback profile
// (no recorder, no armor — the fallback channel must not nest or self-count).
func (s *Server) freshProviderForProfile(id int64) (llm.Provider, string, bool) {
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, "", false
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		return nil, "", false
	}
	var name string
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		name = p.Name
	}
	return prov, name, true
}

// ── API ──

// GET /api/armor/config — headline for the armor page.
func (s *Server) armorGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := armorSettingsCached(r.Context())
	var fallbackName string
	if cfg.FallbackProfileID > 0 {
		if p, _ := s.m.pg.ProfileByID(cfg.FallbackProfileID); p != nil {
			fallbackName = p.Name
		}
	}
	st, err := armorDB.ArmorDayStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st.Builtin = int64(agent.ArmorBuiltinCount())
	writeJSON(w, 200, map[string]any{
		"enabled":        cfg.Enabled,
		"statement_on":   cfg.StatementOn,
		"statement_text": cfg.StatementText,
		"fallback_id":    cfg.FallbackProfileID,
		"fallback_name":  fallbackName,
		"stats":          st,
		"builtin_rules":  agent.ArmorBuiltinCount(),
	})
}

// POST /api/armor/config — update toggles/statement/fallback.
func (s *Server) armorSetConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled       *bool   `json:"enabled"`
		StatementOn   *bool   `json:"statement_on"`
		StatementText *string `json:"statement_text"`
		FallbackID    *int64  `json:"fallback_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	set := func(key, val string) {
		if err := s.m.pg.SetSetting(key, val); err != nil {
			writeErr(w, 500, err.Error())
			panic(http.ErrAbortHandler)
		}
	}
	if body.Enabled != nil {
		set(db.SetArmorEnabled, boolStr(*body.Enabled))
	}
	if body.StatementOn != nil {
		set(db.SetArmorStatementOn, boolStr(*body.StatementOn))
	}
	if body.StatementText != nil {
		set(db.SetArmorStatementText, *body.StatementText)
	}
	if body.FallbackID != nil {
		set(db.SetArmorFallbackProfile, strconv.FormatInt(*body.FallbackID, 10))
	}
	armorCfgMu.Lock()
	armorCfgAt = time.Time{}
	armorStmtMu.Lock()
	armorStmtAt = time.Time{}
	armorStmtMu.Unlock()
	armorEscMu.Lock()
	armorEscAt = time.Time{}
	armorEscMu.Unlock()
	armorCfgMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// GET /api/armor/rules — the editable wordlist rules.
func (s *Server) armorListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.m.pg.ListArmorRules(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Dual shape: local 0.7 pages read `rules`; the Pro armor panel reads
	// `builtin`/`extra` (goaltext-style rules). Project the local rows as extra.
	extra := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		extra = append(extra, map[string]any{"id": r.ID, "from": r.Pattern, "to": r.Replacement, "note": r.Source, "enabled": r.Enabled})
	}
	writeJSON(w, 200, map[string]any{
		"rules": rules, "builtin": []any{}, "builtin_n": 0, "extra": extra, "extra_n": len(extra),
	})
}

// POST /api/armor/rules — add one rule (source: user, or ai via the distiller).
func (s *Server) armorAddRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
		Source      string `json:"source"`
		From        string `json:"from"`
		To          string `json:"to"`
		Note        string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(body.Pattern) == "" {
		body.Pattern = body.From
	}
	if strings.TrimSpace(body.Replacement) == "" {
		body.Replacement = body.To
	}
	if strings.TrimSpace(body.Source) == "" {
		if strings.TrimSpace(body.Note) != "" {
			body.Source = body.Note
		} else {
			body.Source = "user"
		}
	}
	body.Pattern = strings.TrimSpace(body.Pattern)
	if body.Pattern == "" || body.Replacement == "" {
		writeErr(w, 400, "pattern and replacement are required")
		return
	}
	if body.Source == "" {
		body.Source = "user"
	}
	if body.Source != "user" && body.Source != "ai" {
		body.Source = "user"
	}
	rule, err := s.m.pg.AddArmorRule(r.Context(), body.Pattern, body.Replacement, body.Source)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	armorRulesMu.Lock()
	armorRulesAt = time.Time{}
	armorRulesMu.Unlock()
	writeJSON(w, 200, rule)
}

// DELETE /api/armor/rules/{id}
func (s *Server) armorDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	ok, err := s.m.pg.DeleteArmorRule(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "rule not found")
		return
	}
	armorRulesMu.Lock()
	armorRulesAt = time.Time{}
	armorRulesMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/armor/samples — recent refusal samples.
func (s *Server) armorListSamples(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	samples, err := s.m.pg.ListArmorSamples(r.Context(), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"samples": samples})
}

// GET/POST/DELETE /api/armor/presets — escalation layer texts.
func (s *Server) armorListPresets(w http.ResponseWriter, r *http.Request) {
	presets, err := s.m.pg.ListArmorLayerPresets(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := map[string]any{"presets": presets}
	// Dual shape: Pro settings/armor panel reads `items` (text presets table).
	if s.m != nil && s.m.pg != nil {
		if items, e := s.m.pg.ListArmorPresets(); e == nil {
			out["items"] = items
		} else {
			out["items"] = []any{}
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) armorSetPreset(w http.ResponseWriter, r *http.Request) {
	var raw struct {
		Layer   int    `json:"layer"`
		Name    string `json:"name"`
		Content string `json:"content"`
		Text    string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	// Local 0.7 shape: escalation layer preset {layer,name,content}.
	if raw.Layer > 0 && strings.TrimSpace(raw.Content) != "" {
		if raw.Layer > 5 {
			writeErr(w, 400, "layer 1..5 and content are required")
			return
		}
		body := db.ArmorLayerPreset{Layer: raw.Layer, Name: raw.Name, Content: raw.Content}
		if body.Name == "" {
			body.Name = "layer"
		}
		if err := s.m.pg.UpsertArmorLayerPreset(r.Context(), body); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		armorEscMu.Lock()
		armorEscAt = time.Time{}
		armorEscMu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	// Pro shape: named text preset {name,text}.
	name := strings.TrimSpace(raw.Name)
	if name == "" {
		writeErr(w, 400, "preset name is required")
		return
	}
	if len([]rune(name)) > 80 {
		writeErr(w, 400, "preset name is too long (max 80)")
		return
	}
	p, err := s.m.pg.UpsertArmorPreset(name, raw.Text)
	if err != nil {
		writeErr(w, 500, "save preset: "+err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) armorDeletePreset(w http.ResponseWriter, r *http.Request) {
	// Pro text presets delete by row id (?kind=text); local layer presets by layer 1..5.
	if r.URL.Query().Get("kind") == "text" {
		id, err := strconv.ParseInt(r.PathValue("layer"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, 400, "bad preset id")
			return
		}
		if err := s.m.pg.DeleteArmorPreset(id); err != nil {
			writeErr(w, 500, "delete preset: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	layer, _ := strconv.Atoi(r.PathValue("layer"))
	ok, err := s.m.pg.DeleteArmorLayerPreset(r.Context(), layer)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "preset not found")
		return
	}
	armorEscMu.Lock()
	armorEscAt = time.Time{}
	armorEscMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/armor/preview — rewrite a sample text with the wordlist (local,
// free, stable — the fork's 词表预览).
func (s *Server) armorPreview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	rewritten := agent.ArmorPreviewRewrite(r.Context(), body.Text)
	writeJSON(w, 200, map[string]any{"rewritten": rewritten})
}


// armorRuleToggleDual serves POST /api/armor/rules/toggle {"id","enabled"} against
// the local armor_rules table (the rows the dual GET exposes as `extra`).
func (s *Server) armorRuleToggleDual(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      int64 `json:"id"`
		Enabled bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID <= 0 {
		writeErr(w, 400, "invalid JSON or id")
		return
	}
	if _, err := s.m.pg.ExecContext(r.Context(), `UPDATE armor_rules SET enabled=$2 WHERE id=$1`, req.ID, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	armorRulesMu.Lock()
	armorRulesAt = time.Time{}
	armorRulesMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// armorRuleDeleteDual serves DELETE /api/armor/rules?id=N against armor_rules.
func (s *Server) armorRuleDeleteDual(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "id is required")
		return
	}
	ok, err := s.m.pg.DeleteArmorRule(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "rule not found")
		return
	}
	armorRulesMu.Lock()
	armorRulesAt = time.Time{}
	armorRulesMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}
