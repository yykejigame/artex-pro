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
	presets, err := armorDB.ListArmorPresets(ctx)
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
	writeJSON(w, 200, map[string]any{"rules": rules})
}

// POST /api/armor/rules — add one rule (source: user, or ai via the distiller).
func (s *Server) armorAddRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
		Source      string `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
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
	presets, err := s.m.pg.ListArmorPresets(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"presets": presets})
}

func (s *Server) armorSetPreset(w http.ResponseWriter, r *http.Request) {
	var body db.ArmorPreset
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.Layer <= 0 || body.Layer > 5 || strings.TrimSpace(body.Content) == "" {
		writeErr(w, 400, "layer 1..5 and content are required")
		return
	}
	if body.Name == "" {
		body.Name = "layer"
	}
	if err := s.m.pg.UpsertArmorPreset(r.Context(), body); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	armorEscMu.Lock()
	armorEscAt = time.Time{}
	armorEscMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) armorDeletePreset(w http.ResponseWriter, r *http.Request) {
	layer, _ := strconv.Atoi(r.PathValue("layer"))
	ok, err := s.m.pg.DeleteArmorPreset(r.Context(), layer)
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
