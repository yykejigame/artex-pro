package db

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// 战果影响（foothold impact）：把「已拿下的立足点」量化成影响面与可拓展的下一跳资产。
// 数据有两个来源并在 summary 里合并：
//  1. 自动推导——从 findings 的 vulnclass/severity 判定每个资产的 possession 等级（纯函数，
//     无需任何新 agent 行为，对存量 finding 立即生效）。
//  2. 显式记录——foothold_impact 表里的量化影响（接管管理员数、波及用户/数据、下一跳资产），
//     由 UI 手填或 agent 工具写入。只存计数与引用，绝不存明文凭据。

// 权限/影响等级，由低到高。possession 取某资产所有 finding 的最高级。
const (
	AccessNone       = "none"
	AccessRead       = "read"       // 只读信息泄露 / IDOR
	AccessCredential = "credential" // 拿到凭据（口令/私钥/token，仅以指针记）
	AccessWrite      = "write"      // 任意文件写 / 上传
	AccessExec       = "exec"       // 命令执行 / webshell
	AccessAdmin      = "admin"      // 后台超管 / 账号接管会话
	AccessRoot       = "root"       // OS root / 域管
)

var accessRank = map[string]int{
	AccessNone: 0, AccessRead: 1, AccessCredential: 2,
	AccessWrite: 3, AccessExec: 4, AccessAdmin: 5, AccessRoot: 6,
}

// AccessRank exposes the ordering so callers can compare levels.
func AccessRank(level string) int { return accessRank[level] }

// FootholdImpact is one recorded quantitative impact for a foothold.
type FootholdImpact struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	FindingID       *int64    `json:"finding_id,omitempty"`
	AssetID         *int64    `json:"asset_id,omitempty"`
	AccessLevel     string    `json:"access_level"`
	Label           string    `json:"label"`
	AdminsCount     int       `json:"admins_count"`
	UsersAffected   int64     `json:"users_affected"`
	RecordsAffected int64     `json:"records_affected"`
	Reachable       []string  `json:"reachable"`
	Pointer         string    `json:"pointer"`
	Source          string    `json:"source"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// RecordFootholdImpact inserts a new impact row (source "manual" or "agent").
// It never stores plaintext secrets — label/pointer are redacted references only.
func (d *DB) RecordFootholdImpact(im FootholdImpact) (FootholdImpact, error) {
	if im.AccessLevel == "" {
		im.AccessLevel = AccessCredential
	}
	if _, ok := accessRank[im.AccessLevel]; !ok {
		im.AccessLevel = AccessCredential
	}
	if im.Source == "" {
		im.Source = "manual"
	}
	if im.Reachable == nil {
		im.Reachable = []string{}
	}
	err := d.QueryRow(`
INSERT INTO foothold_impact
  (task_id, finding_id, asset_id, access_level, label, admins_count, users_affected, records_affected, reachable, pointer, source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text[],$10,$11)
RETURNING id, created_at, updated_at`,
		im.TaskID, im.FindingID, im.AssetID, im.AccessLevel, im.Label,
		im.AdminsCount, im.UsersAffected, im.RecordsAffected, marshalStringArray(im.Reachable), im.Pointer, im.Source,
	).Scan(&im.ID, &im.CreatedAt, &im.UpdatedAt)
	return im, err
}

// ListFootholdImpacts returns a task's recorded impacts, newest first.
func (d *DB) ListFootholdImpacts(taskID int64) ([]FootholdImpact, error) {
	rows, err := d.Query(`
SELECT id, task_id, finding_id, asset_id, access_level, label,
       admins_count, users_affected, records_affected, array_to_json(reachable)::text, pointer, source, created_at, updated_at
FROM foothold_impact WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FootholdImpact
	for rows.Next() {
		var im FootholdImpact
		var reachJSON string
		if err := rows.Scan(&im.ID, &im.TaskID, &im.FindingID, &im.AssetID, &im.AccessLevel, &im.Label,
			&im.AdminsCount, &im.UsersAffected, &im.RecordsAffected, &reachJSON, &im.Pointer, &im.Source,
			&im.CreatedAt, &im.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(reachJSON), &im.Reachable)
		if im.Reachable == nil {
			im.Reachable = []string{}
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// DeleteFootholdImpact removes one impact row scoped to its task.
func (d *DB) DeleteFootholdImpact(taskID, id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM foothold_impact WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- derivation + summary (pure, testable) ---

// FootholdFinding is the minimal finding view the summary needs.
type FootholdFinding struct {
	ID        int64
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	AssetIDs  []int64
}

// FootholdAsset is the minimal asset view the summary needs.
type FootholdAsset struct {
	ID    int64
	Type  string
	Label string // domain/url/ip, best available
}

// CompromisedAsset is one asset rolled up to its highest access level.
type CompromisedAsset struct {
	AssetID    int64   `json:"asset_id"`
	Label      string  `json:"label"`
	Type       string  `json:"type"`
	Level      string  `json:"level"`
	FindingIDs []int64 `json:"finding_ids"`
}

// FootholdFindingBrief is a clickable finding summary surfaced so the UI can
// drill from a compromised asset into the findings that back it, then on to the
// finding detail page.
type FootholdFindingBrief struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	Level     string `json:"level"`
}

// LevelBucket counts assets at one access level.
type LevelBucket struct {
	Level  string  `json:"level"`
	Count  int     `json:"count"`
	Assets []int64 `json:"asset_ids"`
}

// ExpansionCandidate is a reachable next-hop asset not yet in task scope.
type ExpansionCandidate struct {
	Value   string `json:"value"`
	Kind    string `json:"kind"`   // subdomain|ip|root_domain|target
	Reason  string `json:"reason"` // why it's reachable
	FromID  int64  `json:"from_id,omitempty"`
	InScope bool   `json:"in_scope"`
}

// FootholdSummary is the assembled preview returned to the UI and injected
// into the planner.
type FootholdSummary struct {
	Levels            []LevelBucket        `json:"levels"`
	TopLevel          string               `json:"top_level"`
	CompromisedAssets []CompromisedAsset   `json:"compromised_assets"`
	AdminsCompromised int                  `json:"admins_compromised"`
	UsersAffected     int64                `json:"users_affected"`
	RecordsAffected   int64                `json:"records_affected"`
	FindingCount      int                  `json:"finding_count"`
	Candidates        []ExpansionCandidate `json:"candidates"`
	Impacts           []FootholdImpact     `json:"impacts"`
	// Findings maps finding id → brief, so the UI can render clickable finding
	// rows for any compromised asset without a second request.
	Findings map[int64]FootholdFindingBrief `json:"findings"`
}

// accessLevelForFinding maps a finding's vulnclass/severity to an access level.
// Chinese and English markers are both matched; unknown → read (any confirmed
// finding means at least an information-level touch).
func accessLevelForFinding(vulnclass, name, summary string) string {
	t := strings.ToLower(vulnclass + " " + name + " " + summary)
	switch {
	case InteractiveRootProof(t) || (containsAny(t, "os root", "域管", "domain admin", "system 权限", "提权至 root", "提权 root", "privilege escalation to root", "内核马", "内核木马", "rootkit", "kernel implant", "insmod") && !RootClaimBlockedByFileLoot(t)):
		return AccessRoot
	case containsAny(t, "rce", "命令执行", "代码执行", "remote code", "webshell", "内存马", "command execution"):
		return AccessExec
	case containsAny(t, "超管", "后台超管", "账号接管", "account takeover", "admin session", "会话固定", "session fixation", "登录绕过", "auth bypass", "认证绕过"):
		return AccessAdmin
	case containsAny(t, "任意文件写", "文件写", "arbitrary file write", "file write", "上传", "upload"):
		return AccessWrite
	case containsAny(t, "任意文件读", "文件读", "file read", "lfi", "path traversal", "路径穿越", "任意文件"):
		return AccessRead
	case containsAny(t, "口令", "凭据", "私钥", "credential", "password", "数据库凭据", "config.yaml", "密钥泄露", "token"):
		return AccessCredential
	case containsAny(t, "泄露", "disclosure", "idor", "未授权", "unauthenticated", "information"):
		return AccessRead
	default:
		return AccessRead
	}
}

// adminFindingWeight returns how many admin takeovers a finding represents when
// no explicit count was recorded. Account-takeover/admin-session findings count
// as 1; everything else 0. Explicit foothold_impact.admins_count overrides this.
func adminFindingWeight(level string) int {
	if level == AccessAdmin {
		return 1
	}
	return 0
}

// BuildFootholdSummary rolls findings + recorded impacts + current scope into
// the preview. scopeValues is the set of domains/ips already in task scope
// (lowercased) so candidates can be flagged in_scope.
func BuildFootholdSummary(findings []FootholdFinding, assets map[int64]FootholdAsset, scopeValues map[string]bool, impacts []FootholdImpact) FootholdSummary {
	sum := FootholdSummary{FindingCount: len(findings), Impacts: impacts}
	if sum.Impacts == nil {
		sum.Impacts = []FootholdImpact{}
	}

	// per-asset highest level + contributing findings
	assetLevel := map[int64]string{}
	assetFindings := map[int64][]int64{}
	briefs := map[int64]FootholdFindingBrief{}
	derivedAdmins := 0
	for _, f := range findings {
		lvl := accessLevelForFinding(f.VulnClass, f.Name, f.Summary)
		derivedAdmins += adminFindingWeight(lvl)
		briefs[f.ID] = FootholdFindingBrief{
			ID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity, Level: lvl,
		}
		for _, aid := range f.AssetIDs {
			if accessRank[lvl] > accessRank[assetLevel[aid]] {
				assetLevel[aid] = lvl
			}
			assetFindings[aid] = append(assetFindings[aid], f.ID)
		}
	}
	sum.Findings = briefs

	// recorded impacts override admin/user/record counts and can raise an asset's level
	recordedAdmins, recordedUsers, recordedRecords := 0, int64(0), int64(0)
	for _, im := range impacts {
		recordedAdmins += im.AdminsCount
		recordedUsers += im.UsersAffected
		recordedRecords += im.RecordsAffected
		if im.AssetID != nil && accessRank[im.AccessLevel] > accessRank[assetLevel[*im.AssetID]] {
			assetLevel[*im.AssetID] = im.AccessLevel
		}
	}

	// buckets + compromised asset list
	bucket := map[string][]int64{}
	for aid, lvl := range assetLevel {
		if lvl == AccessNone || lvl == "" {
			continue
		}
		bucket[lvl] = append(bucket[lvl], aid)
		a := assets[aid]
		fids := dedupInt(assetFindings[aid])
		sum.CompromisedAssets = append(sum.CompromisedAssets, CompromisedAsset{
			AssetID: aid, Label: a.Label, Type: a.Type, Level: lvl, FindingIDs: fids,
		})
	}
	for _, lvl := range []string{AccessRoot, AccessAdmin, AccessExec, AccessWrite, AccessCredential, AccessRead} {
		ids := bucket[lvl]
		if len(ids) == 0 {
			continue
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		sum.Levels = append(sum.Levels, LevelBucket{Level: lvl, Count: len(ids), Assets: ids})
		if sum.TopLevel == "" {
			sum.TopLevel = lvl
		}
	}
	sort.SliceStable(sum.CompromisedAssets, func(i, j int) bool {
		return accessRank[sum.CompromisedAssets[i].Level] > accessRank[sum.CompromisedAssets[j].Level]
	})

	sum.AdminsCompromised = recordedAdmins
	if recordedAdmins == 0 {
		sum.AdminsCompromised = derivedAdmins
	}
	sum.UsersAffected = recordedUsers
	sum.RecordsAffected = recordedRecords

	// expansion candidates from recorded reachable targets not yet in scope
	seen := map[string]bool{}
	for _, im := range impacts {
		for _, r := range im.Reachable {
			key := strings.ToLower(strings.TrimSpace(r))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			sum.Candidates = append(sum.Candidates, ExpansionCandidate{
				Value:   r,
				Kind:    guessScopeKind(r),
				Reason:  candidateReason(im),
				FromID:  im.ID,
				InScope: scopeValues[key],
			})
		}
	}
	if sum.Levels == nil {
		sum.Levels = []LevelBucket{}
	}
	if sum.CompromisedAssets == nil {
		sum.CompromisedAssets = []CompromisedAsset{}
	}
	if sum.Candidates == nil {
		sum.Candidates = []ExpansionCandidate{}
	}
	if sum.Findings == nil {
		sum.Findings = map[int64]FootholdFindingBrief{}
	}
	return sum
}

func candidateReason(im FootholdImpact) string {
	label := im.Label
	if label == "" {
		label = im.AccessLevel
	}
	return "经「" + label + "」可达"
}

// guessScopeKind picks a task_scope kind for a reachable target string.
func guessScopeKind(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "target"
	}
	host := v
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	host = strings.SplitN(host, "/", 2)[0]
	host = strings.SplitN(host, ":", 2)[0]
	if looksLikeIP(host) {
		return "ip"
	}
	if strings.Contains(host, ".") && !strings.ContainsAny(host, " _") {
		if root, _ := RootDomain(host); root != "" && root == host {
			return "root_domain"
		}
		return "subdomain"
	}
	return "target" // a subsystem name like "RDS"/"Redis" — informational only
}

func looksLikeIP(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func dedupInt(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	seen := map[int64]bool{}
	var out []int64
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
