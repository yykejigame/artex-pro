package server

import (
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/agent"
)

// seedFusionKBTools refreshes the kb_* tool rows to the Pro knowledge-base tools
// (kb_search / kb_get / kb_add with the Pro schema) and backfills their default
// agent bindings. On databases seeded before the fusion the rows carried the
// local arsenal (PG kb_entries) schema and were bound to worker only, and
// ToolResolve would hand the model the stale schema.
func (s *Server) seedFusionKBTools() {
	want := map[string]bool{"kb_search": true, "kb_get": true, "kb_add": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !want[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[kb] refresh %s schema: %v", sd.Key, err)
		}
	}
	bind := func(agentKey string, keys ...string) {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, keys); err != nil {
			log.Printf("[kb] bind %s -> %v: %v", agentKey, keys, err)
		}
	}
	for _, k := range []string{"kb_search", "kb_get", "kb_add"} {
		bind("worker", k)
		bind("kb_curator", k)
	}
	for _, k := range []string{"kb_search", "kb_get"} {
		bind("planner", k)
		bind("auto", k)
		bind("pentest", k)
	}
}
