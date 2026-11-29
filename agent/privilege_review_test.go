package agent

import (
	"strings"
	"testing"
)

func TestPrivilegeReviewChainsCredsAheadOfExec(t *testing.T) {
	got := RenderPrivilegeReview(
		[]PrivilegeGoal{
			{ID: 10088, State: "open", Text: "落地 webshell 或命令执行"},
			{ID: 2428, State: "met", Text: "业务后台超管会话"},
		},
		[]PrivilegeFinding{
			{ID: 676, Severity: "critical", Text: "config.yaml 生产数据库明文口令 redis sso"},
			{ID: 679, Severity: "high", Text: "未授权文件上传 upload.php"},
			{ID: 9, Severity: "low", Text: "只读信息泄露"},
		},
		[]PrivilegeBlocked{
			{ID: 3106, Summary: "续派 IM 空 fastkey 账号接管，传输故障未跑成"},
			{ID: 3107, Summary: "重派 #3106 IM 空 fastkey 账号接管，model_error 中断"},
			{ID: 2563, Summary: "ThinkPHP ?s= 覆盖后打 webshell，传输故障未跑成"},
		},
	)
	if !strings.Contains(got, "凭据已经在手，还没有命令执行") {
		t.Fatalf("missing cred-before-exec chain:\n%s", got)
	}
	if !strings.Contains(got, "#676") || !strings.Contains(got, "文件写") {
		t.Fatalf("held privileges missing:\n%s", got)
	}
	if !strings.Contains(got, "#2563") {
		t.Fatalf("open-goal interrupt should be resumed:\n%s", got)
	}
	if strings.Contains(got, "#3106") || strings.Contains(got, "fastkey") {
		t.Fatalf("met-goal session replay should not be resumed:\n%s", got)
	}
	if !strings.Contains(got, "不要续派") {
		t.Fatalf("skipped cluster not reported:\n%s", got)
	}
	if strings.Contains(got, "明文口令 ") && strings.Contains(got, "password=") {
		t.Fatalf("secret assignment leaked:\n%s", got)
	}
}

func TestPrivilegeReviewRedactsAssignmentsAndDigits(t *testing.T) {
	got := RenderPrivilegeReview(nil, []PrivilegeFinding{{
		ID: 1, Severity: "high", Text: "password=SuperSecret token=abc 手机 13800138000",
	}}, nil)
	if strings.Contains(got, "SuperSecret") || strings.Contains(got, "13800138000") {
		t.Fatalf("redaction failed:\n%s", got)
	}
	if !strings.Contains(got, "password=[REDACTED]") || !strings.Contains(got, "[D]") {
		t.Fatalf("redaction markers missing:\n%s", got)
	}
}

func TestPrivilegeReviewChainsExecAheadOfRoot(t *testing.T) {
	got := RenderPrivilegeReview(
		[]PrivilegeGoal{{ID: 2427, State: "open", Text: "OS uid=0"}},
		[]PrivilegeFinding{{ID: 88, Severity: "critical", Text: "生产主机内存马 命令执行 webshell"}},
		nil,
	)
	if !strings.Contains(got, "还没有 uid=0") {
		t.Fatalf("missing exec-before-root chain:\n%s", got)
	}
	if strings.Contains(got, "OS root：") {
		t.Fatalf("www exec must not be bucketed as OS root:\n%s", got)
	}
}

func TestPrivilegeReviewFileWriteAsRootProcessIsNotOsRoot(t *testing.T) {
	got := RenderPrivilegeReview(
		[]PrivilegeGoal{{ID: 72128, State: "open", Text: "交互式 uid=0 Runtime.exec"}},
		[]PrivilegeFinding{{ID: 1212, Severity: "critical", Text: "未授权任意文件上传 因 ECP 进程以 root 运行 等同 root 任意文件写入 uid=0"}},
		nil,
	)
	if strings.Contains(got, "OS root：") {
		t.Fatalf("root-owned file write must not be bucketed as OS root:\n%s", got)
	}
	if !strings.Contains(got, "文件写") {
		t.Fatalf("upload must stay in 文件写:\n%s", got)
	}
}

func TestPrivilegeReviewEmpty(t *testing.T) {
	if got := RenderPrivilegeReview(nil, nil, []PrivilegeBlocked{{ID: 1, Summary: "这条路已证伪"}}); got != "" {
		t.Fatalf("non-interrupt block should not render, got %q", got)
	}
}

func TestPlannerPromptMentionsPrivilegeReview(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "权限复盘") {
		t.Fatal("planner prompt must tell the model to read the privilege review first")
	}
	if !strings.Contains(plannerDefaultTmpl, "权限封板") {
		t.Fatal("planner prompt must state the privilege ceiling")
	}
	if !strings.Contains(plannerDefaultTmpl, "uid=0") {
		t.Fatal("planner prompt must treat uid=0 / kernel implant as a raise above www exec")
	}
}
