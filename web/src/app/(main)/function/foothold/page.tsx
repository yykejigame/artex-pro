"use client";

import * as React from "react";

import Link from "next/link";

import { FlagIcon, Loader2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FootholdOverview } from "@/lib/types";

function levelBadge(level: string) {
  const map: Record<string, string> = {
    root: "bg-red-500/15 text-red-500",
    admin: "bg-orange-500/15 text-orange-500",
    exec: "bg-amber-500/15 text-amber-600",
    write: "bg-yellow-500/15 text-yellow-600",
    credential: "bg-blue-500/15 text-blue-500",
    read: "bg-emerald-500/15 text-emerald-600",
  };
  const cls = map[level] ?? "bg-muted text-muted-foreground";
  return (
    <Badge className={`text-[10px] ${cls}`}>{level}</Badge>
  );
}

export default function FootholdOverviewPage() {
  const [data, setData] = React.useState<FootholdOverview | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const d = await api.footholdOverview(200);
        if (alive) setData(d);
      } catch {
        /* best effort */
      } finally {
        if (alive) setLoading(false);
      }
    })();
    const iv = setInterval(() => {
      void api.footholdOverview(200).then((d) => alive && setData(d)).catch(() => {});
    }, 15000);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, []);

  return (
    <div className="flex flex-col gap-4 p-4">
      <h1 className="flex items-center gap-2 text-lg font-semibold">
        <FlagIcon className="size-4" />
        {t("Foothold")}
        <span className="text-sm font-normal text-muted-foreground">{t("cross-task possession overview")}</span>
      </h1>

      {/* totals */}
      <div className="flex flex-wrap gap-2">
        {Object.entries(data?.totals ?? {}).map(([lvl, n]) => (
          <div key={lvl} className="flex items-center gap-1.5">
            {levelBadge(lvl)}
            <span className="text-xs text-muted-foreground">×{n}</span>
          </div>
        ))}
      </div>

      <Card className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{t("Level")}</TableHead>
              <TableHead>{t("admins")}</TableHead>
              <TableHead>{t("assets")}</TableHead>
              <TableHead>{t("users")}</TableHead>
              <TableHead>{t("records")}</TableHead>
              <TableHead>{t("Findings")}</TableHead>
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
            {(data?.tasks ?? []).map((r) => (
              <TableRow key={r.task_id}>
                <TableCell className="font-mono text-xs">{r.task_id}</TableCell>
                <TableCell className="max-w-64 truncate">
                  <Link href={`/function/tasks/detail?id=${r.task_id}&tab=foothold`} className="hover:underline">
                    {r.name || `task ${r.task_id}`}
                  </Link>
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">{r.status}</TableCell>
                <TableCell>{r.top_level ? levelBadge(r.top_level) : <span className="text-xs text-muted-foreground">—</span>}</TableCell>
                <TableCell className="text-xs">{r.admins_compromised || "—"}</TableCell>
                <TableCell className="text-xs">{r.compromised_assets || "—"}</TableCell>
                <TableCell className="text-xs">{r.users_affected || "—"}</TableCell>
                <TableCell className="text-xs">{r.records_affected || "—"}</TableCell>
                <TableCell className="text-xs">{r.finding_count || "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </div>
  );
}
