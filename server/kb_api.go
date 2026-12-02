package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Arsenal knowledge base endpoints (local custom): search/stats/manual CRUD.
// Auto-backfill lives in the db layer (finding confirmed / retest reproduced);
// this API is for operator curation and the web page.

// GET /api/kb/search?q=&type=&verified=&limit=
func (s *Server) kbSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	typ := strings.TrimSpace(r.URL.Query().Get("type"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var verified *bool
	if v := r.URL.Query().Get("verified"); v == "true" || v == "false" {
		b := v == "true"
		verified = &b
	}
	entries, err := s.m.pg.SearchKB(r.Context(), q, typ, verified, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"results": entries, "returned": len(entries)})
}

// GET /api/kb/stats
func (s *Server) kbStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.KBHeadline(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// GET /api/kb/entry/{code}
func (s *Server) kbGet(w http.ResponseWriter, r *http.Request) {
	e, ok, err := s.m.pg.GetKB(r.Context(), r.PathValue("code"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "entry not found")
		return
	}
	writeJSON(w, 200, e)
}

// POST /api/kb/entries — manual create/update (operator curation; the UI's
// "转弹药" from the CVE corpus also lands here).
func (s *Server) kbCreate(w http.ResponseWriter, r *http.Request) {
	var e db.KBEntry
	if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(e.Code) == "" || strings.TrimSpace(e.Title) == "" {
		writeErr(w, 400, "code and title are required")
		return
	}
	if e.Type == "" {
		e.Type = "ammo"
	}
	if e.Type != "ammo" && e.Type != "playbook" && e.Type != "negative" {
		writeErr(w, 400, "type must be ammo / playbook / negative")
		return
	}
	e.Code = strings.TrimSpace(e.Code)
	if err := s.m.pg.UpsertKBEntry(r.Context(), e); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "code": e.Code})
}

// DELETE /api/kb/entry/{code}
func (s *Server) kbDelete(w http.ResponseWriter, r *http.Request) {
	ok, err := s.m.pg.DeleteKB(r.Context(), r.PathValue("code"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "entry not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
