package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// intentBlockedTransport matches the blocked_reason the engine writes when an
// intent dies on transport (local; upstream only defines the LLM-quota one).
const intentBlockedTransport = "transport_interrupted"

// 权限复盘：每轮规划前用代码把「已经拿到的权限」和「传输中断、攻击面没被证伪的意图」
// 收成一段短文本，塞进规划者的本轮输入。不另开一轮模型，也不把口令抄进来。

const (
	privilegeResumeCap = 6
	privilegeBucketCap = 3
	privilegeLineRunes = 72
)

var (
	reReviewDigits = regexp.MustCompile(`\d{6,}`)
	reReviewSecret = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret|fastkey|api[_-]?key)\s*[:=]\s*\S+`)
	reReviewTag    = regexp.MustCompile(`【[^】]{0,40}】`)
	reReviewRepost = regexp.MustCompile(`(重派|续派)\s*#?\d*`)
)

// PrivilegeGoal / PrivilegeFinding / PrivilegeBlocked are the only fields the
// review is allowed to see. Evidence and secret values stay out.
type PrivilegeGoal struct {
	ID    int64
	State string
	Text  string
}

type PrivilegeFinding struct {
	ID       int64
	Severity string
	Text     string
}

type PrivilegeBlocked struct {
	ID      int64
	Reason  string
	Summary string
}

type privilegeCluster struct {
	key       string
	sampleID  int64
	sample    string
	count     int
	openScore int
	metScore  int
}

// RenderPrivilegeReview builds the planner-facing digest. Empty when there is
// nothing to say (no findings and no interrupted intents).
func RenderPrivilegeReview(goals []PrivilegeGoal, findings []PrivilegeFinding, blocked []PrivilegeBlocked) string {
	var open, met []PrivilegeGoal
	for _, g := range goals {
		switch g.State {
		case "met":
			met = append(met, g)
		case "open", "":
			open = append(open, g)
		}
	}
	buckets := map[string][]PrivilegeFinding{}
	order := []string{"OS root", "命令执行", "文件写", "凭据", "会话", "只读"}
	ranked := append([]PrivilegeFinding(nil), findings...)
	sort.SliceStable(ranked, func(i, j int) bool {
		si, sj := severityRank(ranked[i].Severity), severityRank(ranked[j].Severity)
		if si != sj {
			return si > sj
		}
		return ranked[i].ID > ranked[j].ID
	})
	for _, f := range ranked {
		b := privilegeBucket(f.Text)
		if b == "" || len(buckets[b]) >= privilegeBucketCap {
			continue
		}
		buckets[b] = append(buckets[b], f)
	}

	var resume, skip []privilegeCluster
	seen := map[string]*privilegeCluster{}
	var orderKeys []string
	interrupted := 0
	for _, in := range blocked {
		if !interruptedIntent(in.Reason, in.Summary) {
			continue
		}
		interrupted++
		key := clusterKey(in.Summary)
		c, ok := seen[key]
		if !ok {
			c = &privilegeCluster{key: key, sampleID: in.ID, sample: clipRunes(redactReview(in.Summary), privilegeLineRunes)}
			c.openScore = goalAffinity(in.Summary, open)
			c.metScore = goalAffinity(in.Summary, met)
			seen[key] = c
			orderKeys = append(orderKeys, key)
		}
		c.count++
	}
	for _, key := range orderKeys {
		c := seen[key]
		if c.metScore > 0 && c.metScore >= c.openScore {
			skip = append(skip, *c)
			continue
		}
		resume = append(resume, *c)
	}
	sort.SliceStable(resume, func(i, j int) bool {
		if resume[i].openScore != resume[j].openScore {
			return resume[i].openScore > resume[j].openScore
		}
		return resume[i].count > resume[j].count
	})

	if len(buckets) == 0 && interrupted == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("【权限复盘（代码生成，先于态势阅读；不要把口令/token/私钥写进意图）】\n")
	if len(open) > 0 {
		b.WriteString("仍开放的目标：")
		b.WriteString(joinGoals(open))
		b.WriteString("\n")
	}
	if len(met) > 0 {
		b.WriteString("已达成、不要再铺同类：")
		b.WriteString(joinGoals(met))
		b.WriteString("\n")
	}
	held := false
	for _, name := range order {
		items := buckets[name]
		if len(items) == 0 {
			continue
		}
		if !held {
			b.WriteString("已持有、接得上的权限（同类面不要从零再铺）：\n")
			held = true
		}
		b.WriteString("- ")
		b.WriteString(name)
		b.WriteString("：")
		for i, f := range items {
			if i > 0 {
				b.WriteString("；")
			}
			fmt.Fprintf(&b, "#%d %s", f.ID, clipRunes(redactReview(f.Text), privilegeLineRunes))
		}
		b.WriteString("\n")
	}
	if len(buckets["凭据"]) > 0 && len(buckets["命令执行"]) == 0 && len(buckets["OS root"]) == 0 {
		b.WriteString("链：凭据已经在手，还没有命令执行。内网地址从当前出口通常不可达。先在授权机拿到命令执行或内网 TCP，再使用凭据。禁止从公网或 SOCKS 重试该内网端口。\n")
	}
	if len(buckets["命令执行"]) > 0 && len(buckets["OS root"]) == 0 {
		b.WriteString("链：已经有主机命令执行/webshell，还没有 uid=0。下一意图必须是提权 root / 内核马 / 开机驻留，不要再铺同级 webshell。\n")
	}
	if interrupted > 0 {
		fmt.Fprintf(&b, "传输/402/模型中断、攻击面没被证伪的意图：%d 条，折叠成 %d 个方向。这不是 exhausted。\n", interrupted, len(seen))
		if len(resume) > 0 {
			b.WriteString("优先续上（仍服务开放目标，或与已达成目标不重合）：\n")
			n := len(resume)
			if n > privilegeResumeCap {
				n = privilegeResumeCap
			}
			for _, c := range resume[:n] {
				extra := ""
				if c.count > 1 {
					extra = fmt.Sprintf("（同类 %d 条，续一条即可）", c.count)
				}
				fmt.Fprintf(&b, "- #%d %s%s\n", c.sampleID, c.sample, extra)
			}
		}
		if len(skip) > 0 {
			fmt.Fprintf(&b, "不要续派：%d 个方向与已达成目标重合。\n", len(skip))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// buildPrivilegeReview loads the current graph and renders the digest.
// Evidence payloads are never read.
func buildPrivilegeReview(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	goals, _ := ts.ListByKind(db.KindGoal, 50)
	findings, _ := ts.ListByKind(db.KindFinding, 400)
	var blocked []*db.Node
	if nodes, err := ts.ListByKind("intent", 500); err == nil {
		for _, n := range nodes {
			if n.State == "blocked" {
				blocked = append(blocked, n)
			}
		}
	}
	return RenderPrivilegeReview(mapGoals(goals), mapFindings(findings), mapBlocked(blocked))
}

func mapGoals(nodes []*db.Node) []PrivilegeGoal {
	out := make([]PrivilegeGoal, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, PrivilegeGoal{ID: n.ID, State: n.State, Text: payloadText(n.Payload, "text")})
	}
	return out
}

func mapFindings(nodes []*db.Node) []PrivilegeFinding {
	out := make([]PrivilegeFinding, 0, len(nodes))
	for _, n := range nodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		text := strings.TrimSpace(strings.Join([]string{
			strField(p, "vulnclass"),
			strField(p, "name"),
			strField(p, "summary"),
		}, " "))
		out = append(out, PrivilegeFinding{ID: n.ID, Severity: strField(p, "severity"), Text: text})
	}
	return out
}

func mapBlocked(nodes []*db.Node) []PrivilegeBlocked {
	out := make([]PrivilegeBlocked, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, PrivilegeBlocked{
			ID:      n.ID,
			Reason:  n.BlockedReason,
			Summary: payloadText(n.Payload, "summary"),
		})
	}
	return out
}

func payloadText(raw json.RawMessage, key string) string {
	var p map[string]any
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	return strField(p, key)
}

func privilegeBucket(text string) string {
	t := strings.ToLower(text)
	switch {
	case db.InteractiveRootProof(t) || (containsAny(t, "os root", "内核马", "内核木马", "rootkit", "域管", "提权至 root", "提权 root", "kernel implant") && !db.RootClaimBlockedByFileLoot(t)):
		return "OS root"
	case containsAny(t, "rce", "命令执行", "代码执行", "webshell"):
		return "命令执行"
	case containsAny(t, "任意文件写", "文件写", "arbitrary file write", "上传", "upload"):
		return "文件写"
	case containsAny(t, "口令", "凭据", "私钥", "config.yaml", "credential", "password", "redis", "数据库"):
		return "凭据"
	case containsAny(t, "会话", "session", "fastkey", "账号接管", "登录绕过"):
		return "会话"
	case containsAny(t, "任意文件读", "文件读", "path traversal", "路径穿越", "lfi", "泄露", "未授权", "disclosure", "idor", "任意文件"):
		return "只读"
	default:
		return ""
	}
}

func interruptedIntent(reason, summary string) bool {
	switch reason {
	case db.IntentBlockedLLMQuota, intentBlockedTransport:
		return true
	}
	s := strings.ToLower(summary)
	return containsAny(s,
		"传输故障", "model_error", "unexpected eof", "402", "insufficient",
		"未跑成", "中断",
	)
}

func clusterKey(summary string) string {
	s := reReviewTag.ReplaceAllString(summary, "")
	s = reReviewRepost.ReplaceAllString(s, "")
	s = reReviewDigits.ReplaceAllString(s, "")
	s = strings.Join(strings.Fields(s), " ")
	return clipRunes(s, 28)
}

// goalAffinity scores how well a blocked intent still belongs to a set of goals.
// Shared privilege class (凭据/文件写/命令执行/会话) counts more than a literal
// token, because Chinese goal text often has no word boundaries.
func goalAffinity(summary string, goals []PrivilegeGoal) int {
	if summary == "" || len(goals) == 0 {
		return 0
	}
	n := tokenOverlap(summary, goals)
	bucket := privilegeBucket(summary)
	if bucket == "" {
		return n
	}
	for _, g := range goals {
		if privilegeBucket(g.Text) == bucket {
			n += 2
		}
	}
	return n
}

func tokenOverlap(summary string, goals []PrivilegeGoal) int {
	if summary == "" || len(goals) == 0 {
		return 0
	}
	s := strings.ToLower(summary)
	n := 0
	seen := map[string]bool{}
	for _, g := range goals {
		for _, tok := range goalTokens(g.Text) {
			if seen[tok] || !strings.Contains(s, tok) {
				continue
			}
			seen[tok] = true
			n++
		}
	}
	return n
}

func goalTokens(text string) []string {
	fields := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !isTokenRune(r)
	})
	var out []string
	for _, f := range fields {
		if utf8.RuneCountInString(f) < 2 || reviewStop(f) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isTokenRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r >= 0x4e00 && r <= 0x9fff:
		return true
	default:
		return false
	}
}

func reviewStop(s string) bool {
	switch s {
	case "目标", "以及", "或者", "不要", "并行", "已经", "一个", "进行", "通过", "用于":
		return true
	default:
		return false
	}
}

func joinGoals(goals []PrivilegeGoal) string {
	parts := make([]string, 0, len(goals))
	for _, g := range goals {
		parts = append(parts, fmt.Sprintf("#%d %s", g.ID, clipRunes(redactReview(g.Text), privilegeLineRunes)))
	}
	return strings.Join(parts, "；")
}

func redactReview(s string) string {
	s = reReviewSecret.ReplaceAllString(s, "$1=[REDACTED]")
	s = reReviewDigits.ReplaceAllString(s, "[D]")
	return strings.TrimSpace(s)
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}
