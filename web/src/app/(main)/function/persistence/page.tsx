"use client";

import * as React from "react";

import { ShieldCheckIcon, Loader2Icon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Persistence } from "@/lib/types";

function statusBadge(status: string) {
  const map: Record<string, string> = {
    active: "bg-amber-500/15 text-amber-600",
    removed: "bg-emerald-500/15 text-emerald-600",
    unknown: "bg-muted text-muted-foreground",
  };
  return <Badge className={`text-[10px] ${map[status] ?? "bg-muted text-muted-foreground"}`}>{status}</Badge>;
}

export default function PersistencePage() {
  const [items, setItems] = React.useState<Persistence[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      setItems(await api.persistList());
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

  async function report(id: number, status: string) {
    try {
      await api.persistReport(id, status);
      await load();
    } catch (err) {
      setNote((err as Error).message);
    }
  }

  async function remove(id: number) {
    try {
      await api.persistDelete(id);
      await load();
    } catch (err) {
      setNote((err as Error).message);
    }
  }

  const active = items.filter((x) => x.status === "active").length;
  const removed = items.filter((x) => x.status === "removed").length;

  return (
    <div className="flex flex-col gap-4 p-4">
      <h1 className="flex items-center gap-2 text-lg font-semibold">
        <ShieldCheckIcon className="size-4" />
        {t("Persistence ledger")}
        <span className="text-sm font-normal text-muted-foreground">
          {t("what the workers planted on in-scope targets, tracked to removal at engagement end.")}
        </span>
        <span className="ml-auto text-sm text-muted-foreground">
          {t("active")} <b className="text-amber-500">{active}</b> · {t("removed")} <b className="text-emerald-500">{removed}</b>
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
              <TableHead>{t("Kind")}</TableHead>
              <TableHead>{t("Path")}</TableHead>
              <TableHead>{t("Payload")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{t("Removed at")}</TableHead>
              <TableHead className="w-32" />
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
            {!loading && items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={9} className="text-sm text-muted-foreground">
                  {t("Nothing planted — workers register persistence via persist_register (cleanup is required at engagement end).")}
                </TableCell>
              </TableRow>
            ) : null}
            {items.map((p) => (
              <TableRow key={p.id}>
                <TableCell className="font-mono text-xs">{p.id}</TableCell>
                <TableCell className="font-mono text-xs">{p.task_id}</TableCell>
                <TableCell className="text-sm">{p.host || "—"}</TableCell>
                <TableCell>
                  <Badge variant="outline" className="text-[10px]">{p.kind}</Badge>
                </TableCell>
                <TableCell className="max-w-56 truncate text-xs">{p.path || "—"}</TableCell>
                <TableCell className="max-w-56 truncate text-xs text-muted-foreground">{p.payload_ref || "—"}</TableCell>
                <TableCell>{statusBadge(p.status)}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {p.removed_at ? new Date(p.removed_at).toLocaleString() : "—"}
                </TableCell>
                <TableCell>
                  <div className="flex gap-1">
                    {p.status !== "removed" ? (
                      <Button size="sm" variant="outline" onClick={() => void report(p.id, "removed")}>
                        {t("mark removed")}
                      </Button>
                    ) : null}
                    <Button size="sm" variant="ghost" onClick={() => void remove(p.id)}>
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
