package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Lateral-movement ledgers (local custom): shells + persistence inventories
// and the internal-ops overview. Probing a webshell from the server side goes
// through the same target gate the fingerprint probe uses; ssh/session kinds
// are reported by the worker (they need an interactive channel).

// GET /api/shells
func (s *Server) shellsList(w http.ResponseWriter, r *http.Request) {
	shells, err := s.m.pg.ListShells(r.Context(), 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"shells": shells})
}

// POST /api/shells — manual entry (worker uses the shell_register tool).
func (s *Server) shellsCreate(w http.ResponseWriter, r *http.Request) {
	var body db.Shell
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.TaskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	out, err := s.m.pg.CreateShell(r.Context(), body)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// DELETE /api/shells/{id}
func (s *Server) shellsDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	ok, err := s.m.pg.DeleteShell(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "shell not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/shells/{id}/check — server-side probe for webshell/http shells:
// target-gated GET of conn_ref; alive on 2xx/3xx, dead on 4xx/5xx/transport
// error, unchanged for non-HTTP kinds (probe those via the worker).
func (s *Server) shellsCheck(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	shells, err := s.m.pg.ListShells(r.Context(), 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var target *db.Shell
	for i := range shells {
		if shells[i].ID == id {
			target = &shells[i]
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "shell not found")
		return
	}
	ref := strings.TrimSpace(target.ConnRef)
	if target.Kind != "webshell" || !strings.HasPrefix(ref, "http://") && !strings.HasPrefix(ref, "https://") {
		writeErr(w, 400, "only webshell shells with an http(s) conn_ref can be probed server-side; probe ssh/session shells via the worker (shell_report)")
		return
	}
	reqCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if res := intercept.GateRenderedURL(reqCtx, "shell_check", ref); res.Code != "" {
		writeErr(w, 400, "target gate refused the probe: "+res.Code)
		return
	}
	u, err := url.Parse(ref)
	if err != nil {
		writeErr(w, 400, "bad conn_ref URL: "+err.Error())
		return
	}
	status, code := probeHTTP(reqCtx, u)
	_, _ = s.m.pg.ShellReport(r.Context(), id, status)
	writeJSON(w, 200, map[string]any{"status": status, "http_code": code})
}

// probeHTTP is the gated one-shot GET used by the shell check.
func probeHTTP(ctx context.Context, u *url.URL) (string, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "unknown", 0
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse // do not follow: the landing code is the signal
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "dead", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return "alive", resp.StatusCode
	}
	return "dead", resp.StatusCode
}

// GET /api/persist
func (s *Server) persistList(w http.ResponseWriter, r *http.Request) {
	items, err := s.m.pg.ListPersistences(r.Context(), 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// POST /api/persist — manual entry.
func (s *Server) persistCreate(w http.ResponseWriter, r *http.Request) {
	var body db.Persistence
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.TaskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	out, err := s.m.pg.CreatePersistence(r.Context(), body)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// DELETE /api/persist/{id}
func (s *Server) persistDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	ok, err := s.m.pg.DeletePersistence(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/persist/{id}/report {status}
func (s *Server) persistReport(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	ok, err := s.m.pg.PersistenceReport(r.Context(), id, body.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": body.Status})
}

// lateralCache memoizes the overview: the board polls every 20s and each
// build runs ~450 queries (150 per-task foothold kernels), which would
// otherwise steal connections from live workers.
var lateralCache struct {
	mu   sync.Mutex
	at   time.Time
	body []byte
}

// GET /api/lateral/overview — the internal-ops board (local custom):
// subnet cards from the global asset graph, credential reuse references,
// and the shell/persistence counters.
func (s *Server) lateralOverview(w http.ResponseWriter, r *http.Request) {
	if !r.URL.Query().Has("refresh") {
		lateralCache.mu.Lock()
		if len(lateralCache.body) > 0 && time.Since(lateralCache.at) < time.Minute {
			body := lateralCache.body
			lateralCache.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
		lateralCache.mu.Unlock()
	}
	ctx := r.Context()
	rows, err := s.m.pg.Query(`SELECT id, COALESCE(ip,''), COALESCE(domain,''), COALESCE(url,''), type FROM assets WHERE COALESCE(ip,'') <> '' OR COALESCE(domain,'') <> '' LIMIT 20000`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type assetRow struct {
		ID     int64  `json:"id"`
		IP     string `json:"ip"`
		Domain string `json:"domain"`
		URL    string `json:"url"`
		Type   string `json:"type"`
	}
	assets := []assetRow{}
	for rows.Next() {
		var a assetRow
		if err := rows.Scan(&a.ID, &a.IP, &a.Domain, &a.URL, &a.Type); err != nil {
			rows.Close()
			writeErr(w, 500, err.Error())
			return
		}
		assets = append(assets, a)
	}
	rows.Close()

	// foothold-marked assets (explicit impact rows) for the "possessed" badge
	possessed := map[int64]bool{}
	if prows, err := s.m.pg.Query(`SELECT DISTINCT asset_id FROM foothold_impact WHERE asset_id > 0`); err == nil {
		for prows.Next() {
			var id int64
			if err := prows.Scan(&id); err == nil {
				possessed[id] = true
			}
		}
		prows.Close()
	}

	// /24 (and /64 for v6) subnet cards
	type subnetCard struct {
		CIDR       string `json:"cidr"`
		Hosts      int    `json:"hosts"`
		Possessed  int    `json:"possessed"`
		ExampleIP  string `json:"example_ip"`
	}
	cards := map[string]*subnetCard{}
	for _, a := range assets {
		ip := net.ParseIP(strings.TrimSpace(a.IP))
		if ip == nil {
			continue
		}
		var cidr string
		if v4 := ip.To4(); v4 != nil {
			cidr = fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		} else {
			// v6: bucket by the /64 prefix via CIDR masking (DefaultMask is nil for v6)
			mask := net.CIDRMask(64, 128)
			cidr = ip.Mask(mask).String() + "/64"
		}
		card, ok := cards[cidr]
		if !ok {
			card = &subnetCard{CIDR: cidr, ExampleIP: a.IP}
			cards[cidr] = card
		}
		card.Hosts++
		if possessed[a.ID] {
			card.Possessed++
		}
	}
	cardList := make([]subnetCard, 0, len(cards))
	for _, c := range cards {
		cardList = append(cardList, *c)
	}
	for i := 0; i < len(cardList); i++ {
		for j := i + 1; j < len(cardList); j++ {
			if cardList[j].Hosts > cardList[i].Hosts {
				cardList[i], cardList[j] = cardList[j], cardList[i]
			}
		}
	}
	if len(cardList) > 50 {
		cardList = cardList[:50]
	}

	creds, _ := s.m.pg.LateralCredentials(ctx, 100)
	shells, _ := s.m.pg.ListShells(ctx, 0)
	pers, _ := s.m.pg.ListPersistences(ctx, 0)
	payload := map[string]any{
		"subnets":           cardList,
		"credentials":       creds,
		"shells_total":      len(shells),
		"shells_alive":      countBy(shells, funcShellStatus, "alive"),
		"persist_total":     len(pers),
		"persist_active":    countP(pers, "active"),
		"persist_removed":   countP(pers, "removed"),
	}
	body, _ := json.Marshal(payload)
	lateralCache.mu.Lock()
	lateralCache.body, lateralCache.at = body, time.Now()
	lateralCache.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func countBy[T any](items []T, get func(T) string, want string) int {
	n := 0
	for _, it := range items {
		if get(it) == want {
			n++
		}
	}
	return n
}

func countP(items []db.Persistence, status string) int {
	n := 0
	for _, p := range items {
		if p.Status == status {
			n++
		}
	}
	return n
}

func funcShellStatus(s db.Shell) string { return s.Status }
