"use client";

import * as React from "react";

import { TerminalIcon, Loader2Icon, Trash2Icon, RadarIcon, RocketIcon, PlayIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Shell } from "@/lib/types";

function statusBadge(status: string) {
  const map: Record<string, string> = {
    alive: "bg-emerald-500/15 text-emerald-600",
    dead: "bg-red-500/15 text-red-500",
    unknown: "bg-muted text-muted-foreground",
  };
  return <Badge className={`text-[10px] ${map[status] ?? "bg-muted text-muted-foreground"}`}>{status}</Badge>;
}

export default function ShellsPage() {
  const [shells, setShells] = React.useState<Shell[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [note, setNote] = React.useState("");
  const [checking, setChecking] = React.useState<number | null>(null);
  const [execId, setExecId] = React.useState<number | null>(null);
  const [execCmd, setExecCmd] = React.useState("id");
  const [execOut, setExecOut] = React.useState<Record<number, string>>({});
  const [execBusy, setExecBusy] = React.useState(false);

  // deploy wizard
  const [wizard, setWizard] = React.useState(false);
  const [plan, setPlan] = React.useState<{ task_id: string; url_base: string; filename: string; template: string }>({
    task_id: "",
    url_base: "",
    filename: "wp-thumb-regenerate.php",
    template: "php",
  });
  const [planResult, setPlanResult] = React.useState<{
    id: number;
    key: string;
    trigger: string;
    filename: string;
    content_b64: string;
    commands: Record<string, string>;
  } | null>(null);
  const [planBusy, setPlanBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setShells(await api.shellsList());
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const iv = setInterval(() => void load(), 15000);
    return () => clearInterval(iv);
  }, [load]);

  async function check(id: number) {
    setChecking(id);
    setNote("");
    try {
      const res = await api.shellCheck(id);
      setNote(`${t("probe")}: ${res.status}${res.http_code ? ` (HTTP ${res.http_code})` : ""}`);
      await load();
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setChecking(null);
    }
  }

  async function exec(id: number) {
    if (!execCmd.trim()) return;
    setExecBusy(true);
    try {
      const res = await api.shellExec(id, execCmd.trim());
      setExecOut((prev) => ({ ...prev, [id]: res.output }));
    } catch (err) {
      setExecOut((prev) => ({ ...prev, [id]: (err as Error).message }));
    } finally {
      setExecBusy(false);
    }
  }

  async function createPlan() {
    setPlanBusy(true);
    setNote("");
    try {
      const res = await api.shellDeployPlan({
        task_id: Number(plan.task_id),
        url_base: plan.url_base.trim(),
        filename: plan.filename.trim(),
        template: plan.template,
      });
      setPlanResult({ id: res.id, key: res.key, trigger: res.trigger, filename: res.filename, content_b64: res.content_b64, commands: res.commands });
      await load();
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setPlanBusy(false);
    }
  }

  function downloadPlan() {
    if (!planResult) return;
    const bin = atob(planResult.content_b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    const blob = new Blob([arr], { type: "application/x-httpd-php" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = planResult.filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  async function remove(id: number) {
    try {
      await api.shellDelete(id);
      await load();
    } catch (err) {
      setNote((err as Error).message);
    }
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <TerminalIcon className="size-4" />
          {t("Shell management")}
          <span className="text-sm font-normal text-muted-foreground">
            {t("shells the workers landed on in-scope targets — inventory, liveness, deploy wizard and remote exec.")}
          </span>
        </h1>
        <div className="ml-auto">
          <Button size="sm" variant="outline" onClick={() => { setWizard(!wizard); setPlanResult(null); }}>
            <RocketIcon className="size-3.5" /> {t("Deploy wizard")}
          </Button>
        </div>
      </div>

      {note ? <div className="text-sm text-muted-foreground">{note}</div> : null}

      {wizard ? (
        <Card className="flex flex-col gap-2 p-3">
          <div className="text-sm font-medium">{t("Deploy plan")}</div>
          <div className="flex flex-wrap items-center gap-2">
            <Input className="w-28" placeholder={t("task id")} value={plan.task_id} onChange={(e) => setPlan({ ...plan, task_id: e.target.value })} />
            <Input className="w-96" placeholder="https://host/wp-content/uploads/2026/12" value={plan.url_base} onChange={(e) => setPlan({ ...plan, url_base: e.target.value })} />
            <Input className="w-56" placeholder={t("filename")} value={plan.filename} onChange={(e) => setPlan({ ...plan, filename: e.target.value })} />
            <Select value={plan.template} onValueChange={(v) => setPlan({ ...plan, template: v })}>
              <SelectTrigger className="w-28"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="php">php</SelectItem>
                <SelectItem value="gif">gif (image)</SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" onClick={() => void createPlan()} disabled={planBusy}>
              {planBusy ? <Loader2Icon className="size-3.5 animate-spin" /> : null} {t("Generate")}
            </Button>
          </div>
          {planResult ? (
            <div className="flex flex-col gap-1 text-xs">
              <div>
                <span className="text-muted-foreground">{t("trigger")}:</span> <code>{planResult.trigger}</code>
              </div>
              <div>
                <span className="text-muted-foreground">key:</span> <code>{planResult.key}</code>
              </div>
              {(["info", "cmd", "del"] as const).map((k) => (
                <div key={k} className="flex items-center gap-2">
                  <code className="max-w-full truncate">{planResult.commands[k]}</code>
                  <Button size="sm" variant="ghost" onClick={() => void navigator.clipboard.writeText(planResult.commands[k])}>
                    {t("copy")}
                  </Button>
                </div>
              ))}
              <div className="text-muted-foreground">{planResult.commands.note}</div>
              <div>
                <Button size="sm" variant="outline" onClick={downloadPlan}>
                  {t("Download shell file")}
                </Button>
              </div>
            </div>
          ) : null}
        </Card>
      ) : null}

      <Card className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Host")}</TableHead>
              <TableHead>{t("Kind")}</TableHead>
              <TableHead>{t("Reference")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{t("Last check")}</TableHead>
              <TableHead className="w-32" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={8}><Loader2Icon className="size-4 animate-spin" /></TableCell>
              </TableRow>
            ) : null}
            {!loading && shells.length === 0 ? (
              <TableRow>
                <TableCell colSpan={8} className="text-sm text-muted-foreground">
                  {t("No shells registered — use the deploy wizard, or workers register what they land via shell_register.")}
                </TableCell>
              </TableRow>
            ) : null}
            {shells.map((s) => (
              <React.Fragment key={s.id}>
                <TableRow>
                  <TableCell className="font-mono text-xs">{s.id}</TableCell>
                  <TableCell className="font-mono text-xs">{s.task_id}</TableCell>
                  <TableCell className="text-sm">{s.host || "—"}</TableCell>
                  <TableCell><Badge variant="outline" className="text-[10px]">{s.kind}</Badge></TableCell>
                  <TableCell className="max-w-72 truncate text-xs text-muted-foreground">{s.conn_ref || "—"}</TableCell>
                  <TableCell>{statusBadge(s.status)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {s.last_check ? new Date(s.last_check).toLocaleString() : "—"}
                  </TableCell>
                  <TableCell>
                    <div className="flex gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={s.kind !== "webshell" || checking === s.id}
                        title={t("probe")}
                        onClick={() => void check(s.id)}
                      >
                        {checking === s.id ? <Loader2Icon className="size-3 animate-spin" /> : <RadarIcon className="size-3" />}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={s.kind !== "webshell" || !s.secret}
                        title={t("exec")}
                        onClick={() => setExecId(execId === s.id ? null : s.id)}
                      >
                        <PlayIcon className="size-3" />
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => void remove(s.id)}>
                        <Trash2Icon className="size-3" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
                {execId === s.id ? (
                  <TableRow>
                    <TableCell colSpan={8} className="bg-muted/30">
                      <div className="flex items-center gap-2">
                        <Input
                          className="flex-1 font-mono text-xs"
                          value={execCmd}
                          onChange={(e) => setExecCmd(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") void exec(s.id);
                          }}
                          placeholder="id && whoami"
                        />
                        <Button size="sm" onClick={() => void exec(s.id)} disabled={execBusy}>
                          {execBusy ? <Loader2Icon className="size-3 animate-spin" /> : t("run")}
                        </Button>
                      </div>
                      {execOut[s.id] ? (
                        <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-background p-2 text-xs">{execOut[s.id]}</pre>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ) : null}
              </React.Fragment>
            ))}
          </TableBody>
        </Table>
      </Card>
    </div>
  );
}
