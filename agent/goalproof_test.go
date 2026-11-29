package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestGoalProofReject(t *testing.T) {
	goal := &db.Node{Payload: []byte(`{"text":"flag","accept_any":["flag{"]}`)}
	negative := &db.Node{Payload: []byte(`{"summary":"flag 检索 observed 全否，0 命中"}`)}
	if got := goalProofReject(goal, negative, "maybe flag{later}"); got == "" {
		t.Fatal("negative evidence must not prove a goal")
	}
	plain := &db.Node{Payload: []byte(`{"summary":"扫过物料，没有字面"}`)}
	if got := goalProofReject(goal, plain, "检索完成"); !strings.Contains(got, "accept_any") {
		t.Fatalf("missing token should reject, got %q", got)
	}
	if got := goalProofReject(goal, plain, "拿到 flag{abc}"); got != "" {
		t.Fatalf("reason token should pass, got %q", got)
	}
	open := &db.Node{Payload: []byte(`{"text":"无验收门"}`)}
	if got := goalProofReject(open, plain, ""); got != "" {
		t.Fatalf("goal without accept_any stays unchanged, got %q", got)
	}
}

func TestGoalProofRejectFileReadIsNotOsRoot(t *testing.T) {
	goal := &db.Node{Payload: []byte(`{"text":"取得业务主机的服务器 ROOT（Linux uid=0），以及 /etc/shadow 首行"}`)}
	shadow := &db.Node{Payload: []byte(`{"summary":"未授权任意文件读取，已读取 /etc/passwd /etc/shadow，进程 uid=0"}`)}
	if got := goalProofReject(goal, shadow, "shadow 首行即 root"); got == "" {
		t.Fatal("passwd/shadow file-read must not prove an OS-root goal")
	}
	idOut := &db.Node{Payload: []byte(`{"summary":"Runtime.exec id 回显 uid=0(root) gid=0(root) groups=0(root)"}`)}
	if got := goalProofReject(goal, idOut, "id"); got != "" {
		t.Fatalf("id(1) output should prove OS root, got %q", got)
	}
	web := &db.Node{Payload: []byte(`{"text":"获取站点的 Web/应用层最高权限：后台超管或可写 Shell"}`)}
	if got := goalProofReject(web, shadow, "可写"); got != "" {
		t.Fatalf("web-layer goal must not use the OS-root gate, got %q", got)
	}
}
