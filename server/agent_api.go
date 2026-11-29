package server

import "net/http"

// registerAgentAPI mounts stable /api/agent/v1 aliases for Cursor and other
// local tools. Handlers are the same as the console REST; the prefix is the
// contract that upgrades must keep.
func (s *Server) registerAgentAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/agent/v1/health", s.health)
	mux.HandleFunc("GET /api/agent/v1/ready", s.ready)
	mux.HandleFunc("GET /api/agent/v1/stats", s.stats)

	mux.HandleFunc("GET /api/agent/v1/tasks", s.listTasks)
	mux.HandleFunc("POST /api/agent/v1/tasks", s.createTask)
	mux.HandleFunc("GET /api/agent/v1/tasks/{id}", s.getTask)
	mux.HandleFunc("POST /api/agent/v1/tasks/{id}/control", s.control)
	mux.HandleFunc("POST /api/agent/v1/tasks/{id}/instruct", s.agentTaskChat)
	mux.HandleFunc("GET /api/agent/v1/tasks/{id}/assets", s.agentTaskAssets)
	mux.HandleFunc("GET /api/agent/v1/tasks/{id}/findings", s.agentTaskFindings)
	mux.HandleFunc("GET /api/agent/v1/tasks/{id}/foothold", s.footholdSummary)
	mux.HandleFunc("GET /api/agent/v1/tasks/{id}/goals", s.listGoals)
	mux.HandleFunc("POST /api/agent/v1/tasks/{id}/goals", s.addGoal)
	mux.HandleFunc("POST /api/agent/v1/tasks/{id}/constraints", s.addConstraint)

	mux.HandleFunc("GET /api/agent/v1/assets", s.listAssets)
	mux.HandleFunc("GET /api/agent/v1/findings", s.findings)
	mux.HandleFunc("POST /api/agent/v1/chat", s.chat)
}

func injectQueryIfAbsent(r *http.Request, key, val string) {
	q := r.URL.Query()
	if q.Get(key) != "" {
		return
	}
	q.Set(key, val)
	r.URL.RawQuery = q.Encode()
}

func (s *Server) agentTaskAssets(w http.ResponseWriter, r *http.Request) {
	injectQueryIfAbsent(r, "task_id", r.PathValue("id"))
	s.listAssets(w, r)
}

func (s *Server) agentTaskFindings(w http.ResponseWriter, r *http.Request) {
	injectQueryIfAbsent(r, "task", r.PathValue("id"))
	s.findings(w, r)
}

func (s *Server) agentTaskChat(w http.ResponseWriter, r *http.Request) {
	injectQueryIfAbsent(r, "task", r.PathValue("id"))
	s.chat(w, r)
}
