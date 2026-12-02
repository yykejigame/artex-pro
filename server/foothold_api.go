package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 「战果与横向」API：把任务已拿下的立足点汇总成影响面预览，并把记录的下一跳资产
// 一键确认进测试范围。possession 由 findings 自动推导，量化影响（管理员数/波及数据）
// 由 foothold_impact 表显式记录——只存计数与引用，绝不存明文凭据。

// footholdSummary GET /api/tasks/{id}/foothold
func (s *Server) footholdSummary(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	sum, err := s.footholdCompute(t, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sum)
}

// footholdCompute is the shared per-task kernel: findings + assets + scope +
// impacts -> FootholdSummary. Used by the per-task endpoint and the overview.
func (s *Server) footholdCompute(t *Task, taskID int64) (db.FootholdSummary, error) {
	// findings -> minimal view + asset id set
	fs, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: t.ID}, 1, 2000)
	if err != nil {
		return db.FootholdSummary{}, err
	}
	ff := make([]db.FootholdFinding, 0, len(fs))
	aidSet := map[int64]bool{}
	for _, f := range fs {
		ff = append(ff, db.FootholdFinding{
			ID: f.ID, VulnClass: f.VulnClass, Name: f.Name,
			Severity: f.Severity, Summary: f.Summary, AssetIDs: f.AssetIDs,
		})
		for _, a := range f.AssetIDs {
			aidSet[a] = true
		}
	}

	// assets by id (best-effort; asset store may be off)
	assets := map[int64]db.FootholdAsset{}
	if as := s.m.Assets(); as != nil && len(aidSet) > 0 {
		ids := make([]int64, 0, len(aidSet))
		for id := range aidSet {
			ids = append(ids, id)
		}
		if rows, err := as.GetByIDs(ids); err == nil {
			for _, a := range rows {
				assets[a.ID] = db.FootholdAsset{ID: a.ID, Type: a.Type, Label: assetLabel(a)}
			}
		}
	}

	// current scope values (lowercased) for in_scope flagging
	scopeValues := map[string]bool{}
	if as := s.m.Assets(); as != nil {
		if scope, err := as.ListTaskScope(taskID); err == nil {
			for _, sc := range scope {
				for _, v := range []string{sc.Domain, sc.Net, sc.Value} {
					if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
						scopeValues[v] = true
					}
				}
			}
		}
	}

	impacts, err := s.m.pg.ListFootholdImpacts(taskID)
	if err != nil {
		return db.FootholdSummary{}, err
	}
	return db.BuildFootholdSummary(ff, assets, scopeValues, impacts), nil
}

// GET /api/foothold/overview?limit=150 — cross-task foothold aggregation
// (local custom): one row per recent task with its possession headline.
func (s *Server) footholdOverview(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 150
	}
	tasks, err := s.m.pg.ListTasks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type row struct {
		TaskID            int64  `json:"task_id"`
		Name              string `json:"name"`
		Status            string `json:"status"`
		TopLevel          string `json:"top_level"`
		AdminsCompromised int    `json:"admins_compromised"`
		Compromised       int    `json:"compromised_assets"`
		Findings          int    `json:"finding_count"`
		UsersAffected     int64  `json:"users_affected"`
		RecordsAffected   int64  `json:"records_affected"`
	}
	rows := []row{}
	totals := map[string]int{}
	count := 0
	for i := len(tasks) - 1; i >= 0 && count < limit; i-- {
		dt := tasks[i]
		count++
		t, ok := s.m.Task(strconv.FormatInt(dt.ID, 10))
		if !ok {
			continue
		}
		r := row{TaskID: dt.ID, Name: dt.Name, Status: t.Status}
		if sum, err := s.footholdCompute(t, dt.ID); err == nil {
			r.TopLevel = sum.TopLevel
			r.AdminsCompromised = sum.AdminsCompromised
			r.Compromised = len(sum.CompromisedAssets)
			r.Findings = sum.FindingCount
			r.UsersAffected = sum.UsersAffected
			r.RecordsAffected = sum.RecordsAffected
			if sum.TopLevel != "" {
				totals[sum.TopLevel]++
			}
		}
		rows = append(rows, r)
	}
	writeJSON(w, 200, map[string]any{"tasks": rows, "totals": totals})
}

// footholdRecordImpact POST /api/tasks/{id}/foothold/impact
func (s *Server) footholdRecordImpact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var body struct {
		FindingID       *int64   `json:"finding_id"`
		AssetID         *int64   `json:"asset_id"`
		AccessLevel     string   `json:"access_level"`
		Label           string   `json:"label"`
		AdminsCount     int      `json:"admins_count"`
		UsersAffected   int64    `json:"users_affected"`
		RecordsAffected int64    `json:"records_affected"`
		Reachable       []string `json:"reachable"`
		Pointer         string   `json:"pointer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	clean := make([]string, 0, len(body.Reachable))
	for _, rr := range body.Reachable {
		if rr = strings.TrimSpace(rr); rr != "" {
			clean = append(clean, rr)
		}
	}
	im, err := s.m.pg.RecordFootholdImpact(db.FootholdImpact{
		TaskID: taskID, FindingID: body.FindingID, AssetID: body.AssetID,
		AccessLevel: body.AccessLevel, Label: strings.TrimSpace(body.Label),
		AdminsCount: body.AdminsCount, UsersAffected: body.UsersAffected,
		RecordsAffected: body.RecordsAffected, Reachable: clean,
		Pointer: strings.TrimSpace(body.Pointer), Source: "manual",
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, im)
}

// footholdDeleteImpact DELETE /api/tasks/{id}/foothold/impact/{iid}
func (s *Server) footholdDeleteImpact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid impact id")
		return
	}
	deleted, err := s.m.pg.DeleteFootholdImpact(taskID, iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "impact not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// footholdExpand POST /api/tasks/{id}/foothold/expand — confirm a next-hop
// candidate into the task's test scope. Reuses the same minimal-range scope
// writer the add_task_scope tool uses; source=manual (a human clicked confirm).
func (s *Server) footholdExpand(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.Kind == "target" || body.Kind == "" {
		writeErr(w, 400, "该下一跳是子系统名（如 RDS/Redis），不是可登记的域名/IP，仅作参考不入范围")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	reason := body.Reason
	if reason == "" {
		reason = "战果横向：确认下一跳可达资产进入范围"
	}
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}
