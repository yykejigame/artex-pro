package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInjectQueryIfAbsent(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/agent/v1/tasks/12/assets?limit=5", nil)
	injectQueryIfAbsent(req, "task_id", "12")
	q := req.URL.Query()
	if q.Get("task_id") != "12" {
		t.Fatalf("task_id=%q", q.Get("task_id"))
	}
	if q.Get("limit") != "5" {
		t.Fatalf("limit=%q", q.Get("limit"))
	}

	injectQueryIfAbsent(req, "task_id", "99")
	if req.URL.Query().Get("task_id") != "12" {
		t.Fatalf("existing task_id was overwritten")
	}
}

func TestAuthExemptPath(t *testing.T) {
	if !authExemptPath("/api/agent/v1/health") || !authExemptPath("/api/health") {
		t.Fatal("health paths must be exempt")
	}
	if authExemptPath("/api/agent/v1/tasks") {
		t.Fatal("tasks must not be exempt without loopback no-auth")
	}
}

func TestRegisterAgentAPIRoutes(t *testing.T) {
	mux := http.NewServeMux()
	s := &Server{}
	s.registerAgentAPI(mux)
	req := httptest.NewRequest("GET", "/api/agent/v1/health", nil)
	_, pattern := mux.Handler(req)
	if pattern == "" {
		t.Fatal("GET /api/agent/v1/health not registered")
	}
}
