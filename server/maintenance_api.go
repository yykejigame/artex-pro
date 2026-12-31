package server

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Maintenance endpoints (local custom): disk usage reporting and safe artifact
// cleanup. Cleanup only removes re-creatable run artifacts (the out/work/objs
// subdirectories of finished intents) — it never touches PostgreSQL rows, task
// metadata, transcripts, keys, or any task that is running or pinned.

type taskUsageRow struct {
	TaskID    int64  `json:"task_id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	Pinned    bool   `json:"pinned"`
	DirBytes  int64  `json:"dir_bytes"`
	Artifacts int64  `json:"artifact_bytes"` // out/work/objs only
	Files     int64  `json:"files"`
	Oldest    string `json:"oldest_mtime"`
	Newest    string `json:"newest_mtime"`
}

type usageCache struct {
	mu       sync.Mutex
	built    time.Time
	tasks    []taskUsageRow
	total    int64
	totalArt int64
	building bool
}

var maintCache usageCache

var artifactSubdirs = []string{"out", "work", "objs"}

func dirUsage(path string, artifactOnly func(rel string) bool) (bytes, artifacts, files int64, oldest, newest time.Time) {
	_ = filepath.WalkDir(path, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		info, ierr := e.Info()
		if ierr != nil {
			return nil
		}
		files++
		bytes += info.Size()
		if info.ModTime().Before(oldest) || oldest.IsZero() {
			oldest = info.ModTime()
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		if artifactOnly != nil && artifactOnly(p) {
			artifacts += info.Size()
		}
		return nil
	})
	return
}

func isArtifactPath(rel string) bool {
	for _, sub := range artifactSubdirs {
		if strings.HasPrefix(rel, sub+"/") || rel == sub {
			return true
		}
	}
	return false
}

func (s *Server) buildUsage() ([]taskUsageRow, int64, int64, error) {
	tasksRoot := filepath.Join(s.m.dir, "tasks")
	entries, err := os.ReadDir(tasksRoot)
	if err != nil {
		return nil, 0, 0, err
	}
	// task meta from PG (name/status/pinned); tasks missing on disk still listed as zero rows
	type meta struct {
		id     int64
		name   string
		status string
		pinned bool
	}
	metas := map[int64]meta{}
	rows, err := s.m.pg.Query(`SELECT id, name, status, (pinned_at IS NOT NULL) FROM tasks`)
	if err == nil {
		for rows.Next() {
			var m meta
			if err := rows.Scan(&m.id, &m.name, &m.status, &m.pinned); err == nil {
				metas[m.id] = m
			}
		}
		rows.Close()
	}
	var out []taskUsageRow
	var total, totalArt int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue // non-numeric dirs (i_inj etc.) are reported under their own name
		}
		row := taskUsageRow{TaskID: id}
		if m, ok := metas[id]; ok {
			row.Name, row.Status, row.Pinned = m.name, m.status, m.pinned
		}
		b, art, files, oldest, newest := dirUsage(filepath.Join(tasksRoot, e.Name()), isArtifactPath)
		row.DirBytes, row.Artifacts, row.Files = b, art, files
		if !oldest.IsZero() {
			row.Oldest = oldest.UTC().Format("2006-01-02 15:04")
		}
		if !newest.IsZero() {
			row.Newest = newest.UTC().Format("2006-01-02 15:04")
		}
		total += b
		totalArt += art
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DirBytes > out[j].DirBytes })
	return out, total, totalArt, nil
}

// GET /api/maintenance/usage?refresh=1 — per-task disk usage (cached 10 min).
func (s *Server) maintenanceUsage(w http.ResponseWriter, r *http.Request) {
	maintCache.mu.Lock()
	defer maintCache.mu.Unlock()
	if !r.URL.Query().Has("refresh") && time.Since(maintCache.built) < 10*time.Minute && maintCache.tasks != nil {
		writeJSON(w, 200, map[string]any{"tasks": maintCache.tasks, "total": maintCache.total, "artifact_bytes": maintCache.totalArt, "cached_at": maintCache.built.UTC()})
		return
	}
	if maintCache.building {
		writeErr(w, 409, "usage scan already running")
		return
	}
	maintCache.building = true
	maintCache.mu.Unlock()
	tasks, total, totalArt, err := s.buildUsage()
	maintCache.mu.Lock()
	maintCache.building = false
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	maintCache.tasks, maintCache.total, maintCache.totalArt, maintCache.built = tasks, total, totalArt, time.Now()
	writeJSON(w, 200, map[string]any{"tasks": tasks, "total": total, "artifact_bytes": totalArt, "cached_at": maintCache.built.UTC()})
}

type cleanupRequest struct {
	TaskIDs       []int64 `json:"task_ids"`
	OlderThanDays *int    `json:"older_than_days"`
	DryRun        bool    `json:"dry_run"`
}

type cleanedItem struct {
	TaskID  int64    `json:"task_id"`
	Removed []string `json:"removed"`
	Freed   int64    `json:"freed_bytes"`
}

// POST /api/maintenance/cleanup — delete out/work/objs of intents whose last
// write is older than older_than_days (default 14) inside the given finished,
// unpinned tasks. Running and pinned tasks are refused; PG rows stay intact.
func (s *Server) maintenanceCleanup(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	// Dual route: the Pro cleanup page posts {"keys":[...]} to this same path.
	var probe struct {
		Keys []string `json:"keys"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Keys != nil {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		s.postCleanup(w, r)
		return
	}
	var req cleanupRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.TaskIDs) == 0 {
		writeErr(w, 400, "task_ids is required")
		return
	}
	if len(req.TaskIDs) > 200 {
		writeErr(w, 400, "at most 200 tasks per call")
		return
	}
	days := 14
	if req.OlderThanDays != nil && *req.OlderThanDays >= 0 {
		days = *req.OlderThanDays
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	tasksRoot := filepath.Join(s.m.dir, "tasks")
	var results []cleanedItem
	for _, id := range req.TaskIDs {
		t, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok {
			writeErr(w, 404, "task "+strconv.FormatInt(id, 10)+" not found")
			return
		}
		if t.PinnedAt != 0 {
			writeErr(w, 400, "task "+strconv.FormatInt(id, 10)+" is pinned")
			return
		}
		// status: the persisted column lags the runtime state (a live task can
		// read "created"); judge by the derived lifecycle, and only allow the
		// three terminal states to be cleaned.
		if lc := s.resolvedTaskStatus(t); !isTerminalStatus(lc) {
			writeErr(w, 400, "task "+strconv.FormatInt(id, 10)+" is "+lc+" (only finished tasks can be cleaned)")
			return
		}
		taskDir := filepath.Join(tasksRoot, strconv.FormatInt(id, 10))
		entries, err := os.ReadDir(taskDir)
		if err != nil {
			continue // no artifacts on disk
		}
		item := cleanedItem{TaskID: id, Removed: []string{}}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "i") {
				continue
			}
			intentDir := filepath.Join(taskDir, e.Name())
			info, err := e.Info()
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
			for _, sub := range artifactSubdirs {
				sub := filepath.Join(intentDir, sub)
				if st, err := os.Stat(sub); err == nil && st.IsDir() {
					if req.DryRun {
						if b, _, _, _, _ := dirUsage(sub, nil); b > 0 {
							item.Freed += b
						}
					} else if b, _, _, _, _ := dirUsage(sub, nil); b > 0 {
						item.Freed += b
					}
					if !req.DryRun {
						if err := os.RemoveAll(sub); err != nil {
							writeErr(w, 500, err.Error())
							return
						}
					}
					item.Removed = append(item.Removed, filepath.Join(filepath.Base(taskDir), e.Name(), sub))
				}
			}
		}
		if len(item.Removed) > 0 {
			results = append(results, item)
		}
	}
	var freed int64
	for _, it := range results {
		freed += it.Freed
	}
	log.Printf("[maintenance] cleanup dry_run=%v tasks=%d freed≈%d MB", req.DryRun, len(req.TaskIDs), freed>>20)
	maintCache.mu.Lock()
	maintCache.built = time.Time{} // invalidate
	maintCache.mu.Unlock()
	writeJSON(w, 200, map[string]any{"dry_run": req.DryRun, "items": results, "freed_bytes": freed, "cutoff": cutoff.UTC().Format("2006-01-02 15:04")})
}
