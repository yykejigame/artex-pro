package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CVE corpus endpoints (local custom): offline search over the cvelistV5 dump
// plus a guarded in-process import trigger. The repo dir defaults to
// <dataDir>/cvelistV5 and can be moved with ARTEX_CVE_REPO_DIR.

type cveImportState struct {
	running   atomic.Bool
	mu        sync.Mutex
	startedAt time.Time
	finished  time.Time
	imported  int
	skipped   int
	lastErr   string
}

var cveImport cveImportState

func (s *Server) cveRepoDir() string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_CVE_REPO_DIR")); p != "" {
		return p
	}
	return filepath.Join(s.m.dir, "cvelistV5")
}

// GET /api/cve/search?q=&vendor=&year=&limit=
func (s *Server) cveSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	vendor := strings.TrimSpace(r.URL.Query().Get("vendor"))
	year, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("year")))
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 {
		limit = 50
	}
	if q == "" && vendor == "" && year <= 0 {
		writeErr(w, 400, "q (product / component / vulnerability type), vendor or year is required")
		return
	}
	specs, err := s.m.pg.SearchCVEs(r.Context(), q, vendor, year, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"results": specs, "returned": len(specs)})
}

// GET /api/cve/stats — headline for the corpus page (totals + per-year counts).
func (s *Server) cveStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.CVEYearStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cveImport.mu.Lock()
	st2 := map[string]any{
		"total":       st.Total,
		"updated_at":  st.UpdatedAt,
		"year_counts": st.YearCounts,
		"import": map[string]any{
			"running":  cveImport.running.Load(),
			"started":  cveImport.startedAt,
			"finished": cveImport.finished,
			"imported": cveImport.imported,
			"skipped":  cveImport.skipped,
			"error":    cveImport.lastErr,
			"repo_dir": s.cveRepoDir(),
		},
	}
	cveImport.mu.Unlock()
	writeJSON(w, 200, st2)
}

// POST /api/cve/update — run the importer against the repo dir. One at a time;
// concurrent calls answer 409.
func (s *Server) cveUpdate(w http.ResponseWriter, r *http.Request) {
	if !cveImport.running.CompareAndSwap(false, true) {
		writeErr(w, 409, "an import is already running")
		return
	}
	repo := s.cveRepoDir()
	var years []int
	if y := strings.TrimSpace(r.URL.Query().Get("years")); y != "" {
		for _, p := range strings.Split(y, ",") {
			if v, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && v >= 1999 {
				years = append(years, v)
			}
		}
	}
	cveImport.mu.Lock()
	cveImport.startedAt = time.Now()
	cveImport.finished = time.Time{}
	cveImport.imported, cveImport.skipped, cveImport.lastErr = 0, 0, ""
	cveImport.mu.Unlock()
	go func() {
		defer cveImport.running.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		imported, skipped, err := db.ImportCveRepo(ctx, s.m.pg, repo, years, func(done, total int, msg string) {
			log.Printf("[cve-import] %s", msg)
		})
		cveImport.mu.Lock()
		cveImport.imported, cveImport.skipped = imported, skipped
		if err != nil {
			cveImport.lastErr = err.Error()
		}
		cveImport.finished = time.Now()
		cveImport.mu.Unlock()
		if err != nil {
			log.Printf("[cve-import] finished with error after %d imported: %v", imported, err)
		} else {
			log.Printf("[cve-import] finished: imported=%d skipped=%d", imported, skipped)
		}
	}()
	writeJSON(w, 202, map[string]any{"started": true, "repo_dir": repo})
}
