"use client";

import * as React from "react";

import { HardDriveIcon, Loader2Icon, RefreshCwIcon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { CleanupResult, MaintenanceUsage } from "@/lib/types";

function fmtMB(b: number) {
  if (b < 1024 * 1024) return "0";
  if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(0)} MB`;
  return `${(b / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

export default function MaintenancePage() {
  const [usage, setUsage] = React.useState<MaintenanceUsage | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [days, setDays] = React.useState("14");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<CleanupResult | null>(null);
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async (refresh?: boolean) => {
    setLoading(true);
    try {
      setUsage(await api.maintenanceUsage(refresh));
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load(false);
  }, [load]);

  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function selectable(u: MaintenanceTaskUsageLite) {
    return !u.pinned && u.status !== "running" && u.status !== "paused" && u.status !== "queued";
  }

  async function runCleanup(dry: boolean) {
    if (selected.size === 0) {
      setNote(t("nothing selected"));
      return;
    }
    setBusy(true);
    setNote("");
    try {
      const res = await api.maintenanceCleanup([...selected], Number(days) || 14, dry);
      setResult(res);
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <Trash2Icon className="size-4" />
          {t("Cleanup")}
        </h1>
        <span className="text-sm text-muted-foreground">
          {t("Select finished, unpinned tasks, preview, then purge out/work/objs of old intents.")}
        </span>
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => void load(true)} disabled={loading}>
            <RefreshCwIcon className="size-3.5" /> {t("Refresh usage")}
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <label className="text-sm text-muted-foreground">{t("older than (days)")}</label>
        <Input className="w-24" value={days} onChange={(e) => setDays(e.target.value)} />
        <Button size="sm" variant="outline" onClick={() => void runCleanup(true)} disabled={busy}>
          {t("Dry run")}
        </Button>
        <Button size="sm" variant="destructive" onClick={() => void runCleanup(false)} disabled={busy}>
          {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <Trash2Icon className="size-3.5" />}
          {t("Purge selected")}
        </Button>
        {usage ? (
          <span className="text-sm text-muted-foreground">
            {fmtMB(usage.total)} · {t("artifact bytes")} {fmtMB(usage.artifact_bytes)} · {usage.tasks.length} × {t("task")}
          </span>
        ) : null}
      </div>
      {note ? <div className="text-sm text-destructive">{note}</div> : null}
      {result ? (
        <Card className="p-3 text-sm">
          <div className="font-medium">
            {result.dry_run ? t("Dry run") : t("Purge selected")}: {t("freed ≈")} {fmtMB(result.freed_bytes)} ({result.cutoff})
          </div>
          {result.items.map((it) => (
            <div key={it.task_id} className="mt-1 text-xs text-muted-foreground">
              task {it.task_id}: {it.removed.length} dirs, {fmtMB(it.freed_bytes)}
            </div>
          ))}
        </Card>
      ) : null}

      <Card className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-10" />
              <TableHead>#</TableHead>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{fmtHeader()}</TableHead>
              <TableHead>{t("artifact bytes")}</TableHead>
              <TableHead>{t("Files")}</TableHead>
              <TableHead>{t("newest_mtime")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={8}>
                  <Loader2Icon className="size-4 animate-spin" />
                </TableCell>
              </TableRow>
            ) : null}
            {(usage?.tasks ?? []).map((u) => (
              <TableRow key={u.task_id} className={selectable(u) ? "" : "opacity-50"}>
                <TableCell>
                  <input
                    type="checkbox"
                    className="size-3.5"
                    disabled={!selectable(u)}
                    checked={selected.has(u.task_id)}
                    onChange={() => toggle(u.task_id)}
                  />
                </TableCell>
                <TableCell className="font-mono text-xs">{u.task_id}</TableCell>
                <TableCell className="max-w-72 truncate text-sm">{u.name || `task ${u.task_id}`}</TableCell>
                <TableCell>
                  {u.pinned ? <Badge variant="secondary" className="text-[10px]">pinned</Badge> : <span className="text-xs text-muted-foreground">{u.status || "—"}</span>}
                </TableCell>
                <TableCell className="text-xs font-medium">{fmtMB(u.dir_bytes)}</TableCell>
                <TableCell className="text-xs">{fmtMB(u.artifact_bytes)}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{u.files.toLocaleString()}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{u.newest_mtime || "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </div>
  );
}

function fmtHeader() {
  return (
    <span className="inline-flex items-center gap-1">
      <HardDriveIcon className="size-3" /> MB
    </span>
  );
}

type MaintenanceTaskUsageLite = {
  pinned: boolean;
  status: string;
};
