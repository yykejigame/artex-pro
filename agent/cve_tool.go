package agent

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// CVE corpus lookup (local custom): a read-only offline search over the local
// cvelistV5 dump, so the worker can map a target fingerprint (product/version
// seen on the wire) to candidate CVEs without touching the network. Nil store
// = tool answers "not populated".

var (
	cveMu    sync.RWMutex
	cveStore *db.DB
)

// SetGlobalCVEStore wires the corpus store once at server assembly; every
// ToolSet reads it lazily, so tasks started before/after an import are equal.
func SetGlobalCVEStore(d *db.DB) {
	cveMu.Lock()
	defer cveMu.Unlock()
	cveStore = d
}

func globalCVEStore() *db.DB {
	cveMu.RLock()
	defer cveMu.RUnlock()
	return cveStore
}

func (t *ToolSet) cveSearchTool() actool.CoreTool {
	const name = "cve_search"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Search the local offline CVE corpus (CVEProject/cvelistV5, descriptions and reference links only, no network). " +
			"Use it when a target fingerprint or a response banner reveals a product/component and you want candidate CVEs for it, " +
			"or to cite a CVE id in a fact or finding. Query with a product name (PAN-OS, Struts2), a component plus a vulnerability type (tomcat path traversal), or a CVE id. " +
			"Returns up to `limit` (max 100) matches: cve_id, year, vendor, product, description, refs. A corpus with total=0 means it was never imported — say so instead of retrying.",
		Schema: obj(map[string]any{
			"q":      str("product / component / vulnerability type / CVE id; Postgres websearch syntax"),
			"vendor": str("optional vendor filter"),
			"year":   map[string]any{"type": "integer", "description": "optional year filter"},
			"limit":  map[string]any{"type": "integer", "description": "max results (default 20, cap 100)"},
		}, "q"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Q      string `json:"q"`
				Vendor string `json:"vendor"`
				Year   int    `json:"year"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			if a.Q == "" && a.Vendor == "" && a.Year == 0 {
				return actool.Errorf("q (product / component / vulnerability type) is required"), nil
			}
			if a.Limit <= 0 {
				a.Limit = 20
			}
			store := globalCVEStore()
			if store == nil {
				return actool.Errorf("cve_search unavailable: the CVE corpus is not populated (run cmd/cveimport or POST /api/cve/update)"), nil
			}
			specs, err := store.SearchCVEs(ctx, a.Q, a.Vendor, a.Year, a.Limit)
			if err != nil {
				return actool.Errorf("cve_search failed: " + err.Error()), nil
			}
			if len(specs) == 0 {
				res, err2 := jsonResult(map[string]any{"results": []any{}, "note": "no match; try a broader product name or drop the year filter"})
				return res, err2
			}
			out := make([]map[string]any, 0, len(specs))
			for _, s := range specs {
				desc := s.Description
				if len(desc) > 600 {
					desc = desc[:600] + "…"
				}
				out = append(out, map[string]any{
					"cve_id": s.CVEID, "year": s.Year, "vendor": s.Vendor, "product": s.Product,
					"description": desc, "refs": s.Refs,
				})
			}
			res, err2 := jsonResult(map[string]any{"results": out, "returned": len(out)})
			return res, err2
		},
	})
}
