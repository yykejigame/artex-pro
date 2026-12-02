package server

import (
	"net/http"
	"time"
)

// LLM usage summary (local custom): cost-style aggregation over llm_usage for
// the dashboard card — totals, cache hit rate, per-model and per-day breakdowns
// over a selectable window. llm_usage already carries cache_read/cache_write.

var usageRanges = map[string]time.Duration{
	"7d":  7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour,
	"3m":  91 * 24 * time.Hour,
	"6m":  182 * 24 * time.Hour,
	"1y":  365 * 24 * time.Hour,
}

type usageTotals struct {
	Calls        int64   `json:"calls"`
	Input        int64   `json:"input"`
	Output       int64   `json:"output"`
	CacheRead    int64   `json:"cache_read"`
	CacheWrite   int64   `json:"cache_write"`
	CacheHitRate float64 `json:"cache_hit_rate"` // cache_read / (input + cache_read), 0 when no reads
}

// GET /api/llm/usage/summary?range=7d|30d|3m|6m|1y
func (s *Server) llmUsageSummary(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "30d"
	}
	dur, ok := usageRanges[rng]
	if !ok {
		writeErr(w, 400, "range must be one of 7d, 30d, 3m, 6m, 1y")
		return
	}
	since := time.Now().Add(-dur)

	var tot usageTotals
	if err := s.m.pg.QueryRow(`SELECT count(*), COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
		COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0) FROM llm_usage WHERE ts >= $1`, since).
		Scan(&tot.Calls, &tot.Input, &tot.Output, &tot.CacheRead, &tot.CacheWrite); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if den := tot.Input + tot.CacheRead; den > 0 {
		tot.CacheHitRate = float64(tot.CacheRead) / float64(den)
	}

	type modelRow struct {
		Model string `json:"model"`
		usageTotals
	}
	models := []modelRow{}
	mrows, err := s.m.pg.Query(`SELECT COALESCE(model,'?'), count(*), COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
		COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0) FROM llm_usage WHERE ts >= $1 GROUP BY 1
		ORDER BY COALESCE(sum(input_tokens),0)+COALESCE(sum(output_tokens),0) DESC LIMIT 10`, since)
	if err == nil {
		for mrows.Next() {
			var m modelRow
			if err := mrows.Scan(&m.Model, &m.Calls, &m.Input, &m.Output, &m.CacheRead, &m.CacheWrite); err == nil {
				models = append(models, m)
			}
		}
		mrows.Close()
	}

	type dayRow struct {
		Day    string `json:"day"`
		Input  int64  `json:"input"`
		Output int64  `json:"output"`
	}
	days := []dayRow{}
	drows, err := s.m.pg.Query(`SELECT to_char(date_trunc('day', ts), 'YYYY-MM-DD'), COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0)
		FROM llm_usage WHERE ts >= $1 GROUP BY 1 ORDER BY 1`, since)
	if err == nil {
		for drows.Next() {
			var d dayRow
			if err := drows.Scan(&d.Day, &d.Input, &d.Output); err == nil {
				days = append(days, d)
			}
		}
		drows.Close()
	}

	writeJSON(w, 200, map[string]any{
		"range":  rng,
		"since":  since.Unix(),
		"total":  tot,
		"models": models,
		"days":   days,
	})
}
