"use client";

import * as React from "react";

import { TerminalIcon, Loader2Icon, Trash2Icon, RadarIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Shell } from "@/lib/types";

function statusBadge(status: string) {
  const map: Record<string, string> = {
    alive: "bg-emerald-500/15 text-emerald-600",
    dead: "bg-red-500/15 text-red-500",
    unknown: "bg-muted text-muted-foreground",
    active: "bg-amber-500/15 text-amber-600",
    removed: "bg-emerald-500/15 text-emerald-600",
  };
  return <Badge className={`text-[10px] ${map[status] ?? "bg-muted text-muted-foreground"}`}>{status}</Badge>;
}

export default function ShellsPage() {
  const [shells, setShells] = React.useState<Shell[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [note, setNote] = React.useState("");
  const [checking, setChecking] = React.useState<number | null>(null);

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
      <h1 className="flex items-center gap-2 text-lg font-semibold">
        <TerminalIcon className="size-4" />
        {t("Shell management")}
        <span className="text-sm font-normal text-muted-foreground">
          {t("shells the workers landed on in-scope targets — inventory and liveness; credentials stay in the encrypted store.")}
        </span>
      </h1>

      {note ? <div className="text-sm text-muted-foreground">{note}</div> : null}

      <Card className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Host")}</TableHead>
              <TableHead>{t("User")}</TableHead>
              <TableHead>{t("Kind")}</TableHead>
              <TableHead>{t("Reference")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{t("Last check")}</TableHead>
              <TableHead className="w-24" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={9}>
                  <Loader2Icon className="size-4 animate-spin" />
                </TableCell>
              </TableRow>
            ) : null}
            {!loading && shells.length === 0 ? (
              <TableRow>
                <TableCell colSpan={9} className="text-sm text-muted-foreground">
                  {t("No shells registered — workers register what they land via shell_register.")}
                </TableCell>
              </TableRow>
            ) : null}
            {shells.map((s) => (
              <TableRow key={s.id}>
                <TableCell className="font-mono text-xs">{s.id}</TableCell>
                <TableCell className="font-mono text-xs">{s.task_id}</TableCell>
                <TableCell className="text-sm">{s.host || "—"}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{s.username || "—"}</TableCell>
                <TableCell>
                  <Badge variant="outline" className="text-[10px]">{s.kind}</Badge>
                </TableCell>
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
                      title={s.kind === "webshell" ? t("probe") : t("probe via the worker")}
                      onClick={() => void check(s.id)}
                    >
                      {checking === s.id ? <Loader2Icon className="size-3 animate-spin" /> : <RadarIcon className="size-3" />}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => void remove(s.id)}>
                      <Trash2Icon className="size-3" />
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </div>
  );
}
