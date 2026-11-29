package db

import "testing"

func TestRejectFindingKeepsOnePerClass(t *testing.T) {
	held := []AdmissionItem{{
		ID:   715,
		Text: "CardHolder/getholderpagelist 缺 tenant-scope 跨租户读",
	}}
	id, reason := RejectFinding(held, "另一接口 GetPageKcCardFlows 缺租户作用域跨商户读")
	if id != 715 || reason == "" {
		t.Fatalf("same-class endpoint should be rejected, id=%d reason=%q", id, reason)
	}
	id, reason = RejectFinding(held, "OrderAppeal orderId 未参数化拼接 SQL")
	if id != 0 || reason != "" {
		t.Fatalf("a new class at the same rung should be admitted once, id=%d reason=%q", id, reason)
	}
	id, reason = RejectFinding(held, "登录 IP 白名单可被绕过，尚未取得超管会话")
	if id != 0 || reason != "" {
		t.Fatalf("an allowlist bypass without a session is its own class, id=%d reason=%q", id, reason)
	}
}

func TestRejectIntentMustRaiseRung(t *testing.T) {
	held := []AdmissionItem{
		{ID: 734, Text: "legacy /api/Card/GetList 缺 tenant-scope 跨租户读"},
		{ID: 804, Text: "connectrole 跨主体角色写"},
	}
	live := []AdmissionItem{{ID: 17816, Text: "继续铺另一个跨租户读接口"}}
	if got := RejectIntent(held, nil, "再找一个未覆盖的跨商户读接口"); got == "" {
		t.Fatal("same-rung intent should be rejected once a ceiling exists")
	}
	if got := RejectIntent(held, live, "换措辞再派一条跨租户读"); !containsAnyFold(got, "已有意图") {
		t.Fatalf("duplicate live intent should be named, got %q", got)
	}
	if got := RejectIntent(held, nil, "拿下 admin 门内超管会话"); got != "" {
		t.Fatalf("raising to an admin session should be admitted, got %q", got)
	}
	if got := RejectIntent(held, nil, "在源站取立足点"); got != "" {
		t.Fatalf("raising to a host foothold should be admitted, got %q", got)
	}
	if got := RejectIntent(nil, nil, "先看未授权配置泄露"); got != "" {
		t.Fatalf("cold start should accept the first intent, got %q", got)
	}
}

func TestNegatedHostClaimDoesNotSealTheCeiling(t *testing.T) {
	held := []AdmissionItem{{ID: 9, Text: "没有命令执行，也没有立足点"}}
	class, rung := ClassifyAdmission(held[0].Text)
	if class == "os" || rung >= 3 {
		t.Fatalf("a negated host claim must not seal OS: %s rung %d", class, rung)
	}
	if got := RejectIntent(held, nil, "拿下门内超管会话"); got != "" {
		t.Fatalf("admin session should still be admittable, got %q", got)
	}
}

func TestEnforcementDoesNotSealHostExecution(t *testing.T) {
	text := "认证绕过/签名网关旁路 (Broken Authentication - Missing Signature Enforcement) 大量管理接口无签名头即可直达"
	class, rung := ClassifyAdmission(text)
	if class == "os" || rung >= 3 {
		t.Fatalf("Enforcement must not count as command execution: %s rung %d", class, rung)
	}
	for _, decoy := range []string{"source code", "forced logout", "commerce"} {
		if c, r := ClassifyAdmission(decoy); c == "os" || r >= 3 {
			t.Fatalf("%q must not count as command execution", decoy)
		}
	}
	held := []AdmissionItem{
		{ID: 35, Text: text},
		{ID: 240, Text: "未授权文件上传。扩展名白名单生效，故不升级为任意文件写/RCE。"},
		{ID: 804, Text: "connectrole 跨主体角色写"},
	}
	if c, r := ClassifyAdmission(held[1].Text); c == "os" || r >= 3 {
		t.Fatalf("an explicit non-upgrade must not seal host execution: %s rung %d", c, r)
	}
	if got := RejectIntent(held, nil, "拿下 admin.kbitpay.com 的门内超管会话"); got != "" {
		t.Fatalf("admin session should pass the false ceiling, got %q", got)
	}
	if got := RejectIntent(held, nil, "在生产主机上取得命令执行/立足点"); got != "" {
		t.Fatalf("host foothold should pass the false ceiling, got %q", got)
	}
	if c, r := ClassifyAdmission("生产主机上已取得命令执行"); c != "os" || r != 3 {
		t.Fatalf("a real command-execution claim should still count: %s rung %d", c, r)
	}
}

func TestGateLabelQuoteDoesNotSealHostExecution(t *testing.T) {
	text := "候选方向（待验证，非确认漏洞）。不写文件、不投 webshell。当前因平台缺陷类封板（「主机命令执行」槽位被占用"
	class, rung := ClassifyAdmission(text)
	if class == "os" || rung >= 3 {
		t.Fatalf("quoting the gate label must not seal host execution: %s rung %d", class, rung)
	}
	held := []AdmissionItem{{ID: 890, Text: text}, {ID: 804, Text: "connectrole 跨主体角色写"}}
	if got := RejectIntent(held, nil, "拿下 admin.kbitpay.com 的门内超管会话"); got != "" {
		t.Fatalf("admin session should pass a quoted gate label, got %q", got)
	}
	if c, r := ClassifyAdmission("生产主机上已取得命令执行"); c != "os" || r != 3 {
		t.Fatalf("a real command-execution claim should still count: %s rung %d", c, r)
	}
}

func TestAdminSessionRequiresPossession(t *testing.T) {
	class, rung := ClassifyAdmission("白名单绕过后尝试拿超管会话，oracle 显示账号存在")
	if class == "admin-session" || rung >= 2 {
		t.Fatalf("a bypass oracle is not a held admin session: %s rung %d", class, rung)
	}
	class, rung = ClassifyAdmission("门内超管会话已取得")
	if class != "admin-session" || rung != 2 {
		t.Fatalf("a held session should raise: %s rung %d", class, rung)
	}
}

func TestRootIsAboveHostExecution(t *testing.T) {
	if c, r := ClassifyAdmission("生产主机上已取得命令执行"); c != "os" || r != 3 {
		t.Fatalf("www exec should stay rung 3: %s rung %d", c, r)
	}
	if c, r := ClassifyAdmission("已取得 os root / uid=0"); c != "os-root" || r != 4 {
		t.Fatalf("uid=0 claim should be os-root: %s rung %d", c, r)
	}
	if c, r := ClassifyAdmission("落地内核马"); c != "os-root" || r != 4 {
		t.Fatalf("kernel implant finding should be os-root: %s rung %d", c, r)
	}
	held := []AdmissionItem{{ID: 12, Text: "生产主机上已取得命令执行 / 内存马"}}
	if got := RejectIntent(held, nil, "再打一个 webshell"); got == "" {
		t.Fatal("same-rung www exec intent must be refused")
	}
	if got := RejectIntent(held, nil, "提权 root / 落地内核马"); got != "" {
		t.Fatalf("privesc after www exec must be admitted, got %q", got)
	}
	if got := RejectIntent(held, nil, "开机驻留 + uid=0"); got != "" {
		t.Fatalf("persist-to-root after www exec must be admitted, got %q", got)
	}
	heldRoot := []AdmissionItem{{ID: 99, Text: "已取得 os root uid=0"}}
	if got := RejectIntent(heldRoot, nil, "再种一个内核马"); got == "" {
		t.Fatal("another kernel intent at the same rung must be refused")
	}
	if got := RejectIntent(held, nil, "从越权接口再读一条"); got == "" {
		t.Fatal("read-class intent under an exec ceiling must be refused")
	}
}

func TestNegatedUid0ChainDoesNotSealRoot(t *testing.T) {
	text := "8860 与死端口不可区分，因此 /register→/http/<hex>/→uid=0 主链本轮无法启动，服务器 ROOT 未取得。"
	c, r := ClassifyAdmission(text)
	if c == "os-root" || r >= 3 {
		t.Fatalf("a failed uid=0 chain must not seal os-root: %s rung %d", c, r)
	}
	held := []AdmissionItem{{ID: 1226, Text: text}}
	if got := RejectIntent(held, nil, "拿下门内超管会话"); got != "" {
		t.Fatalf("admin session must pass a failed-root finding, got %q", got)
	}
	if got := RejectIntent(held, nil, "取得可交互命令执行立足点"); got != "" {
		t.Fatalf("host exec must pass a failed-root finding, got %q", got)
	}
	if got := RejectIntent(held, nil, "提权到 uid=0"); got != "" {
		t.Fatalf("real uid=0 intent must still be admitted, got %q", got)
	}
}

func TestFileReadAndRootProcessWriteAreNotOsRoot(t *testing.T) {
	lfi := "未授权任意文件读取 Path Traversal 已读取 /etc/passwd /etc/shadow 进程 uid=0"
	c, r := ClassifyAdmission(lfi)
	if c == "os-root" || r >= 3 {
		t.Fatalf("LFI must not be os-root: %s rung %d", c, r)
	}
	upload := "未授权任意文件上传 因 ECP 进程以 root 运行，等同 root 任意文件写入 uid=0"
	c, r = ClassifyAdmission(upload)
	if c == "os-root" {
		t.Fatalf("root-owned file write must not seal os-root: %s rung %d", c, r)
	}
	held := []AdmissionItem{{ID: 1211, Text: lfi}, {ID: 1212, Text: upload}}
	if got := RejectIntent(held, nil, "种 JSP Runtime.exec 拿交互式 uid=0"); got != "" {
		t.Fatalf("interactive root after file RW must be admitted, got %q", got)
	}
	if c, r := ClassifyAdmission("id 回显 uid=0(root) gid=0(root)"); c != "os-root" || r != 4 {
		t.Fatalf("id(1) output should still be os-root: %s rung %d", c, r)
	}
}
