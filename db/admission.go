package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// AdmissionItem is one already-held finding or one live intent, reduced to the
// text the admission gate is allowed to see. Evidence and secrets stay out.
type AdmissionItem struct {
	ID   int64
	Text string
}

// ClassifyAdmission maps a finding or intent onto one defect class and a privilege
// rung. Rungs only move up: 0 read, 1 write, 2 an admin session actually in hand,
// 3 command execution on a host (www/webshell/RCE), 4 OS root / kernel implant /
// uid=0. A bypass, an oracle, or another list endpoint stays on the rung of its
// defect class. www exec and uid=0 are different rungs so a foothold does not
// block privilege-escalation intents.
func ClassifyAdmission(text string) (class string, rung int) {
	return classifyAdmission(text, false)
}

func classifyAdmission(text string, intent bool) (class string, rung int) {
	t := strings.ToLower(text)
	switch {
	case rootClaim(t, intent):
		return "os-root", 4
	case osClaim(t, intent):
		return "os", 3
	case adminSessionHeld(t):
		return "admin-session", 2
	case containsAnyFold(t, "connectrole", "updaterole", "detelerole", "roleconnectpermission", "角色绑定", "角色写", "改角色", "user/update"):
		return "write:role", 1
	case containsAnyFold(t, "文件写", "任意文件", "上传", "upload", "path traversal"):
		return "write:file", 1
	case containsAnyFold(t, "sqli", "sql注入", "未参数化"):
		return "read:sqli", 0
	case containsAnyFold(t, "ssrf"):
		return "read:ssrf", 0
	case containsAnyFold(t, "配置泄露", "syssetting", "getinfo", "未授权配置"):
		return "read:config", 0
	case containsAnyFold(t, "用户枚举", "存在性", "预言机", "oracle"):
		return "read:enum", 0
	case containsAnyFold(t, "白名单", "40010", "x-forwarded-for", "xff"):
		return "read:allowlist", 0
	case containsAnyFold(t, "租户", "tenant-scope", "tenant scope", "idor", "越权", "跨租户", "跨商户", "缺租户", "无作用域"):
		return "read:tenant", 0
	default:
		return "read:other", 0
	}
}

// RejectFinding reports when text restates a defect class the task already holds.
// The first finding of a class is admitted. A later one, including a new endpoint
// of the same class, is not.
func RejectFinding(held []AdmissionItem, text string) (existingID int64, reason string) {
	class, _ := ClassifyAdmission(text)
	for _, h := range held {
		hc, _ := ClassifyAdmission(h.Text)
		if hc != class {
			continue
		}
		return h.ID, fmt.Sprintf(
			"缺陷类「%s」已有发现 #%d。同义接口不要再登记成新漏洞，把新端点用 record_fact 补到这条上。只有权限等级更高的新类（门内超管会话、主机命令执行，或 uid=0/内核马）才准入。",
			admissionClassLabel(class), h.ID,
		)
	}
	return 0, ""
}

// RejectIntent reports when a planner intent does not raise the privilege rung
// past what the task already holds, or repeats a raise that is already queued.
// An empty ledger still accepts the first intent of each class.
func RejectIntent(held, live []AdmissionItem, summary string) string {
	class, rung := classifyAdmission(summary, true)
	if id := sameClass(live, class); id > 0 {
		return fmt.Sprintf(
			"缺陷类「%s」已有意图 #%d 在排队或执行。不要换措辞再派。",
			admissionClassLabel(class), id,
		)
	}
	maxHeld := -1
	var ceilingID int64
	var ceilingClass string
	for _, h := range held {
		hc, hr := ClassifyAdmission(h.Text)
		if hr > maxHeld {
			maxHeld = hr
			ceilingID = h.ID
			ceilingClass = hc
		}
	}
	if maxHeld >= 0 && rung <= maxHeld {
		return fmt.Sprintf(
			"当前权限停在「%s」（发现 #%d）。这条意图仍是「%s」，没有抬高权限，拒绝下发。下一意图只能是门内超管会话、主机命令执行/立足点，或 uid=0/内核马提权。同义接口用 record_fact。",
			admissionClassLabel(ceilingClass), ceilingID, admissionClassLabel(class),
		)
	}
	return ""
}

func sameClass(items []AdmissionItem, class string) int64 {
	for _, it := range items {
		hc, _ := classifyAdmission(it.Text, true)
		if hc == class {
			return it.ID
		}
	}
	return 0
}

// InteractiveRootProof is id(1)/whoami/SYSTEM output. Reading /etc/passwd,
// /etc/shadow, or noting that Tomcat runs as root is not this.
func InteractiveRootProof(t string) bool {
	t = strings.ToLower(t)
	return hasAnyToken(t,
		"uid=0(root)",
		"uid=0 (",
		"gid=0(root)",
		"euid=0",
		"nt authority\\system",
		"nt authority/system",
	)
}

// RootClaimBlockedByFileLoot reports a finding that mentions uid=0 / root only
// because a file was read or the service process is root-owned. Those stay on
// the file-write / file-read rung so a later Runtime.exec/SSH intent can raise.
func RootClaimBlockedByFileLoot(t string) bool {
	t = strings.ToLower(t)
	if InteractiveRootProof(t) {
		return false
	}
	return hasAnyToken(t,
		"/etc/passwd", "/etc/shadow",
		"任意文件读", "任意文件读取", "file read",
		"lfi", "path traversal", "路径穿越",
		"进程以 root", "进程 root", "tomcat 进程",
		"以 root 运行", "等同 root",
	)
}

// rootClaim is uid=0 / kernel implant / domain admin — strictly above www exec.
// Bare "提权" or "crontab" is not enough (those collide with 越权/recon).
// A finding that only looted passwd/shadow or observed a root-owned process
// is not interactive root; intents that ask for uid=0 still count.
func rootClaim(t string, intent bool) bool {
	if InteractiveRootProof(t) {
		return true
	}
	if !intent && RootClaimBlockedByFileLoot(t) {
		return false
	}
	markers := []string{
		"uid=0", "uid = 0",
		"os root",
		"提权至 root", "提权到 root", "提权 root",
		"privilege escalation to root",
		"内核马", "内核木马", "内核模块", "内核植入", "内核驻留",
		"rootkit", "kernel implant", "kernel module",
		"nt authority\\system", "nt authority/system",
		"system 权限",
		"域管", "domain admin",
		"insmod",
	}
	if intent {
		markers = append(markers,
			"打到 root", "打到 uid=0", "开机驻留", "启动项驻留",
			"种内核", "落地内核",
		)
	}
	return claimWithMarkers(t, intent, markers)
}

// osClaim treats a finding as host execution only when the text is not a negation.
// An intent that asks for a foothold counts, because that is the raise being requested.
// uid=0 / "os root" belong to rootClaim (rung 4), not here.
func osClaim(t string, intent bool) bool {
	// 旧词表里 "webshell"/"rce"/"uid=0" 在任何 finding 正文里出现即把该 finding
	// 判成"主机命令执行"，导致 IDOR/文件读/对象存储类 finding 把封板基线钉在 rung3，
	// 规划者任何未抬高档位的意图都被无条件拒绝（第129-135轮全线 0 意图的根因）。
	// 收窄为只认"已在本机取得执行"的断言式短语。
	markers := []string{"命令执行", "代码执行", "内存马", "remote code execution"}
	if intent {
		markers = append(markers, "立足点", "webshell")
	}
	return claimWithMarkers(t, intent, markers)
}

func claimWithMarkers(t string, intent bool, markers []string) bool {
	if intent {
		return hasAnyToken(t, markers...)
	}
	// A finding counts as host execution only when a whole token is claimed,
	// and the words just before it are not a denial ("不升级为 RCE").
	for _, m := range markers {
		at := tokenIndex(t, m)
		if at < 0 || tokenDenied(t, at) {
			continue
		}
		return true
	}
	return false
}

// adminSessionHeld is a session already issued, not a login form that can be reached.
func adminSessionHeld(t string) bool {
	if !containsAnyFold(t, "超管会话", "门内会话", "总后台会话", "总后台角色", "admin session") {
		return false
	}
	if containsAnyFold(t, "绕过", "oracle", "预言", "未取得", "没有会话") && !containsAnyFold(t, "已取得", "已登录", "会话已") {
		return false
	}
	return true
}

func admissionClassLabel(class string) string {
	switch class {
	case "os-root":
		return "OS root/内核马"
	case "os":
		return "主机命令执行"
	case "admin-session":
		return "门内超管会话"
	case "write:role":
		return "角色写"
	case "write:file":
		return "文件写"
	case "read:sqli":
		return "SQL 注入"
	case "read:ssrf":
		return "SSRF"
	case "read:config":
		return "未授权配置"
	case "read:enum":
		return "账号枚举"
	case "read:allowlist":
		return "IP 白名单"
	case "read:tenant":
		return "跨租户读"
	default:
		return "同级其他读"
	}
}

func admissionFindingsTx(tx *sql.Tx, taskID int64) ([]AdmissionItem, error) {
	rows, err := tx.Query(`
SELECT id, vulnclass || ' ' || COALESCE(name,'') || ' ' || summary
FROM findings
WHERE task_id=$1 AND COALESCE(status,'pending') NOT IN ('false_positive','ignored','duplicate')
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAdmission(rows)
}

// AdmissionFindings loads the task ledger the planner gate compares against.
func (s *ExplorationStore) AdmissionFindings(taskID int64) ([]AdmissionItem, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT id, vulnclass || ' ' || COALESCE(name,'') || ' ' || summary
FROM findings
WHERE task_id=$1 AND COALESCE(status,'pending') NOT IN ('false_positive','ignored','duplicate')
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAdmission(rows)
}

// AdmissionLiveIntents loads open and running intent summaries.
func (s *ExplorationStore) AdmissionLiveIntents() ([]AdmissionItem, error) {
	rows, err := s.db.Query(`
SELECT id, payload FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')
ORDER BY id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdmissionItem
	for rows.Next() {
		var it AdmissionItem
		var raw []byte
		if err := rows.Scan(&it.ID, &raw); err != nil {
			return nil, err
		}
		var p map[string]any
		_ = json.Unmarshal(raw, &p)
		it.Text, _ = p["summary"].(string)
		out = append(out, it)
	}
	return out, rows.Err()
}

func scanAdmission(rows *sql.Rows) ([]AdmissionItem, error) {
	var out []AdmissionItem
	for rows.Next() {
		var it AdmissionItem
		if err := rows.Scan(&it.ID, &it.Text); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func containsAnyFold(s string, parts ...string) bool {
	return hasAnyToken(s, parts...)
}

func hasAnyToken(s string, parts ...string) bool {
	for _, p := range parts {
		if tokenIndex(s, p) >= 0 {
			return true
		}
	}
	return false
}

// tokenIndex returns the byte index of token in s. ASCII tokens must sit on
// word boundaries, so "rce" does not match inside "Enforcement" or "source".
// Tokens without ASCII letters match as a plain substring.
func tokenIndex(s, token string) int {
	if token == "" || !strings.Contains(s, token) {
		return -1
	}
	if !asciiWordToken(token) {
		return strings.Index(s, token)
	}
	for from := 0; from < len(s); {
		rel := strings.Index(s[from:], token)
		if rel < 0 {
			return -1
		}
		at := from + rel
		end := at + len(token)
		before := at == 0 || !asciiWordByte(s[at-1])
		after := end == len(s) || !asciiWordByte(s[end])
		if before && after {
			return at
		}
		from = at + 1
	}
	return -1
}

func asciiWordToken(token string) bool {
	for i := 0; i < len(token); i++ {
		if asciiWordByte(token[i]) {
			return true
		}
	}
	return false
}

func asciiWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// tokenDenied reports a negation in the short run of text before or after at,
// or the gate quoting its own label (封板（「主机命令执行」槽位) rather than a
// claim that execution was achieved. "uid=0 主链无法启动" is a miss, not root.
func tokenDenied(s string, at int) bool {
	head := []rune(s[:at])
	if len(head) > 16 {
		head = head[len(head)-16:]
	}
	prev := string(head)
	if strings.Contains(prev, "不") || strings.Contains(prev, "未") || strings.Contains(prev, "非") || strings.Contains(prev, "没") || strings.Contains(prev, "无") {
		return true
	}
	after := []rune(s[at:])
	if len(after) > 20 {
		after = after[:20]
	}
	next := string(after)
	if strings.Contains(next, "无法") || strings.Contains(next, "未取得") || strings.Contains(next, "没有取得") || strings.Contains(next, "未拿到") {
		return true
	}
	meta := head
	if len(meta) > 24 {
		meta = meta[len(meta)-24:]
	}
	tail := []rune(s[at:])
	if len(tail) > 16 {
		tail = tail[:16]
	}
	win := string(meta) + string(tail)
	return strings.Contains(win, "封板") || strings.Contains(win, "槽位") || strings.Contains(win, "缺陷类")
}
