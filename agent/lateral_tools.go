package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Lateral ledgers (local custom): the worker registers shells it lands and
// persistence it plants on in-scope targets, then reports status changes
// (alive/dead, removed). Inventory + cleanup traceability for authorized
// tasks — references only, never plaintext credentials.

var (
	lateralMu    sync.RWMutex
	lateralStore *db.DB
)

func SetGlobalLateralStore(d *db.DB) {
	lateralMu.Lock()
	defer lateralMu.Unlock()
	lateralStore = d
}

func globalLateralStore() *db.DB {
	lateralMu.RLock()
	defer lateralMu.RUnlock()
	return lateralStore
}

func lateralTaskID(t *ToolSet) int64 {
	if t == nil {
		return 0
	}
	return t.taskID
}

func (t *ToolSet) shellRegisterTool() actool.CoreTool {
	const name = "shell_register"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Register a shell you have landed on an in-scope target (webshell URL, SSH connection reference, or agent session). " +
			"References only — never put passwords or private keys in conn_ref or notes (task credentials store those). " +
			"Registering makes the shell visible to the operator and checkable later. One call per shell; re-registering the same host+conn_ref adds a duplicate, prefer updating with shell_report.",
		Schema: obj(map[string]any{
			"host":     str("target host the shell lives on"),
			"username": str("account the shell runs as (empty if unknown)"),
			"kind":     map[string]any{"type": "string", "enum": []string{"webshell", "ssh", "session", "other"}, "description": "shell kind"},
			"conn_ref": str("reference: webshell URL, or host:port + key path note for SSH (no secrets)"),
			"secret":   str("webshell only: the key/secret guarding the shell URL (enables server-side exec)"),
			"notes":    str("free context, e.g. how it was obtained"),
		}, "host", "kind", "conn_ref"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host     string `json:"host"`
				Username string `json:"username"`
				Kind     string `json:"kind"`
				ConnRef  string `json:"conn_ref"`
				Secret   string `json:"secret"`
				Notes    string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			store := globalLateralStore()
			if store == nil || lateralTaskID(t) <= 0 {
				return actool.Errorf("shell_register unavailable outside a task"), nil
			}
			switch a.Kind {
			case "webshell", "ssh", "session", "other":
			default:
				a.Kind = "other"
			}
			s, err := store.CreateShell(ctx, db.Shell{
				TaskID: lateralTaskID(t), Host: a.Host, Username: a.Username,
				Kind: a.Kind, ConnRef: a.ConnRef, Secret: a.Secret, Notes: a.Notes,
			})
			if err != nil {
				return actool.Errorf("shell_register failed: " + err.Error()), nil
			}
			res, rerr := jsonResult(map[string]any{"id": s.ID, "status": s.Status, "note": "visible to the operator; probe it with shell_report after checking"})
			return res, rerr
		},
	})
}

func (t *ToolSet) shellReportTool() actool.CoreTool {
	const name = "shell_report"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Report a shell's liveness after you probed it (e.g. re-requested the webshell URL, re-connected SSH). " +
			"alive = it responded as expected; dead = gone/patched; unknown = could not tell. This keeps the operator's shell inventory truthful.",
		Schema: obj(map[string]any{
			"id":     map[string]any{"type": "integer", "description": "shell id from shell_register"},
			"status": map[string]any{"type": "string", "enum": []string{"alive", "dead", "unknown"}, "description": "probed status"},
		}, "id", "status"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID     int64  `json:"id"`
				Status string `json:"status"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			store := globalLateralStore()
			if store == nil {
				return actool.Errorf("shell_report unavailable"), nil
			}
			ok, err := store.ShellReport(ctx, a.ID, a.Status)
			if err != nil {
				return actool.Errorf("shell_report failed: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf("no shell with id " + strconv.FormatInt(a.ID, 10)), nil
			}
			res, rerr := jsonResult(map[string]any{"ok": true, "status": a.Status})
			return res, rerr
		},
	})
}

func (t *ToolSet) persistRegisterTool() actool.CoreTool {
	const name = "persist_register"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Register a persistence mechanism you planted on an in-scope target (crontab entry, systemd unit, authorized_keys line, webshell, registry key...). " +
			"path = where it lives on the target; payload_ref = what was planted (reference, no secrets). " +
			"The operator tracks these for cleanup at engagement end — register everything you plant, always.",
		Schema: obj(map[string]any{
			"host":        str("target host"),
			"kind":        map[string]any{"type": "string", "enum": []string{"crontab", "systemd", "authorized_keys", "webshell", "registry", "startup", "other"}},
			"path":        str("location on the target, e.g. /etc/cron.d/x or ~/.ssh/authorized_keys line"),
			"payload_ref": str("what was planted (reference/description, no secrets)"),
			"notes":       str("free context"),
		}, "host", "kind", "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host       string `json:"host"`
				Kind       string `json:"kind"`
				Path       string `json:"path"`
				PayloadRef string `json:"payload_ref"`
				Notes      string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			store := globalLateralStore()
			if store == nil || lateralTaskID(t) <= 0 {
				return actool.Errorf("persist_register unavailable outside a task"), nil
			}
			switch a.Kind {
			case "crontab", "systemd", "authorized_keys", "webshell", "registry", "startup", "other":
			default:
				a.Kind = "other"
			}
			p, err := store.CreatePersistence(ctx, db.Persistence{
				TaskID: lateralTaskID(t), Host: a.Host, Kind: a.Kind,
				Path: a.Path, PayloadRef: a.PayloadRef, Notes: a.Notes,
			})
			if err != nil {
				return actool.Errorf("persist_register failed: " + err.Error()), nil
			}
			res, rerr := jsonResult(map[string]any{"id": p.ID, "status": p.Status, "note": "registered for cleanup tracking; report removal with persist_report"})
			return res, rerr
		},
	})
}

func (t *ToolSet) persistReportTool() actool.CoreTool {
	const name = "persist_report"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Report a persistence mechanism's state: still active, or removed during cleanup (engagement end requires removing what you planted). " +
			"removed stamps the cleanup time the operator's report needs.",
		Schema: obj(map[string]any{
			"id":     map[string]any{"type": "integer", "description": "persistence id from persist_register"},
			"status": map[string]any{"type": "string", "enum": []string{"active", "removed", "unknown"}},
		}, "id", "status"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID     int64  `json:"id"`
				Status string `json:"status"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			store := globalLateralStore()
			if store == nil {
				return actool.Errorf("persist_report unavailable"), nil
			}
			ok, err := store.PersistenceReport(ctx, a.ID, a.Status)
			if err != nil {
				return actool.Errorf("persist_report failed: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf("no persistence with id " + strconv.FormatInt(a.ID, 10)), nil
			}
			res, rerr := jsonResult(map[string]any{"ok": true, "status": a.Status})
			return res, rerr
		},
	})
}

var _ = fmt.Sprintf
