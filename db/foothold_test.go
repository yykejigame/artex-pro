package db

import "testing"

func TestAccessLevelForFinding(t *testing.T) {
	cases := []struct {
		vc, name, summary, want string
	}{
		{"RCE", "命令执行", "webshell", AccessExec},
		{"Unauthenticated Arbitrary File Write", "任意文件写", "upload", AccessWrite},
		{"会话固定", "后台超管会话", "admin session", AccessAdmin},
		{"未授权配置泄露", "config.yaml 数据库凭据", "明文口令", AccessCredential},
		{"Information Disclosure", "IDOR", "未授权读取", AccessRead},
		{"privilege escalation to root", "OS root", "域管", AccessRoot},
		{"RCE", "内核马", "insmod uid=0", AccessRoot},
		{"未授权任意文件读取", "Path Traversal Arbitrary File Read", "/etc/passwd /etc/shadow 进程 uid=0", AccessRead},
		{"未授权任意文件上传", "任意文件写入", "因 ECP 进程以 root 运行，等同 root 任意文件写入 uid=0", AccessWrite},
		{"RCE", "Runtime.exec", "uid=0(root) gid=0(root)", AccessRoot},
		{"something unknown", "", "", AccessRead},
	}
	for _, c := range cases {
		if got := accessLevelForFinding(c.vc, c.name, c.summary); got != c.want {
			t.Errorf("accessLevelForFinding(%q)=%q want %q", c.vc, got, c.want)
		}
	}
}

func TestBuildFootholdSummaryRollupAndCandidates(t *testing.T) {
	findings := []FootholdFinding{
		{ID: 1, VulnClass: "未授权配置泄露", Name: "config.yaml 明文口令", AssetIDs: []int64{10}},
		{ID: 2, VulnClass: "会话固定", Name: "后台超管接管", AssetIDs: []int64{10, 11}},
		{ID: 3, VulnClass: "Information Disclosure", Name: "IDOR", AssetIDs: []int64{12}},
	}
	assets := map[int64]FootholdAsset{
		10: {ID: 10, Type: "service", Label: "jk.example.com"},
		11: {ID: 11, Type: "endpoint", Label: "/admin"},
		12: {ID: 12, Type: "service", Label: "api.example.com"},
	}
	scope := map[string]bool{"admin.example.com": true}
	impacts := []FootholdImpact{
		{ID: 5, AccessLevel: AccessAdmin, Label: "后台超管", AdminsCount: 3, UsersAffected: 50000,
			Reachable: []string{"admin.example.com", "10.0.0.5", "RDS"}, AssetID: ptr(11)},
	}

	s := BuildFootholdSummary(findings, assets, scope, impacts)

	// asset 10 highest level = admin (session fixation beats credential)
	if s.TopLevel != AccessAdmin {
		t.Fatalf("top level = %q want admin", s.TopLevel)
	}
	// recorded admins_count overrides derived count
	if s.AdminsCompromised != 3 {
		t.Fatalf("admins = %d want 3 (recorded override)", s.AdminsCompromised)
	}
	if s.UsersAffected != 50000 {
		t.Fatalf("users = %d want 50000", s.UsersAffected)
	}
	// candidates: admin.example.com in scope, 10.0.0.5 ip (not in scope), RDS target
	var inScope, ipCand, targetCand bool
	for _, c := range s.Candidates {
		switch c.Value {
		case "admin.example.com":
			inScope = c.InScope
		case "10.0.0.5":
			ipCand = c.Kind == "ip" && !c.InScope
		case "RDS":
			targetCand = c.Kind == "target"
		}
	}
	if !inScope {
		t.Error("admin.example.com should be flagged in_scope")
	}
	if !ipCand {
		t.Error("10.0.0.5 should be an ip candidate not in scope")
	}
	if !targetCand {
		t.Error("RDS should be a target (subsystem) candidate")
	}
}

func TestBuildFootholdSummaryDerivedAdminsWhenNoRecord(t *testing.T) {
	findings := []FootholdFinding{
		{ID: 1, VulnClass: "账号接管", Name: "admin takeover", AssetIDs: []int64{1}},
		{ID: 2, VulnClass: "后台超管会话", Name: "", AssetIDs: []int64{2}},
	}
	s := BuildFootholdSummary(findings, map[int64]FootholdAsset{}, map[string]bool{}, nil)
	if s.AdminsCompromised != 2 {
		t.Fatalf("derived admins = %d want 2", s.AdminsCompromised)
	}
}

func ptr(v int64) *int64 { return &v }
