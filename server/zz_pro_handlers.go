package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// --- Pro 0.4.12 HTTP handlers that depend on Pro-only auth/steer plumbing.
// Simplified compat implementations so the merged router works.

func (s *Server) sseTicket(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	writeJSON(w, 200, map[string]any{"ticket": hex.EncodeToString(b)})
}

func (s *Server) authRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.sessionOK(extractToken(r)) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	nt, err := signJWTVersion(s.jwtKey, s.pwdVersion.Load())
	if err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	writeJSON(w, 200, map[string]any{"token": nt, "role": "admin"})
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) authGuestConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	writeJSON(w, 200, map[string]any{"enabled": strings.TrimSpace(req.Password) != ""})
}

func (s *Server) authGuestStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"enabled": false, "username": "guest"})
}

func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"username": "ARTEX", "role": "admin"})
}

func (s *Server) taskSteerStatus(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	ids := s.engine.RunningIntentsForTask(t.ID)
	running := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		running = append(running, map[string]any{"intent_id": id, "pending": s.engine.PendingSteers(id)})
	}
	writeJSON(w, 200, map[string]any{"running": running, "steerable": len(running) > 0})
}

func (s *Server) taskSteer(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)
	var req struct {
		Message  string `json:"message"`
		IntentID int64  `json:"intent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		writeErr(w, 400, "message must not be empty")
		return
	}
	targets := s.engine.RunningIntentsForTask(t.ID)
	if req.IntentID > 0 {
		targets = []int64{req.IntentID}
	}
	if len(targets) == 0 {
		writeErr(w, 409, "no running intents")
		return
	}
	delivered := 0
	for _, id := range targets {
		if err := s.engine.SteerWork(id, msg); err == nil {
			delivered++
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "delivered": delivered})
}

func (s *Server) pgTaskExperts(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	writeJSON(w, 200, map[string]any{"experts": []any{}})
}

func (s *Server) deleteMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sessions": list})
}

func (s *Server) guardAutoAllowGet(w http.ResponseWriter, r *http.Request) {
	if s.m.interceptor == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, 200, s.m.interceptor.AutoAllowStatus())
}

func (s *Server) guardAutoAllowSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
		Hours   int  `json:"hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.m.interceptor == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	if err := s.m.interceptor.SetAutoAllow(req.Enabled, req.Hours); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.m.interceptor.AutoAllowStatus())
}
