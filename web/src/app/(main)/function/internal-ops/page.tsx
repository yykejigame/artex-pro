"use client";

import * as React from "react";

import { NetworkIcon, Loader2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LateralCredential, LateralOverview } from "@/lib/types";

function SubnetCard({ card }: { card: LateralOverview["subnets"][number] }) {
  return (
    <Card className="p-3">
      <div className="flex items-center justify-between">
        <span className="font-mono text-sm font-semibold">{card.cidr}</span>
        {card.possessed > 0 ? (
          <Badge className="bg-red-500/15 text-[10px] text-red-500">
            {card.possessed} {t("possessed")}
          </Badge>
        ) : null}
      </div>
      <div className="mt-1 text-xs text-muted-foreground">
        {card.hosts} {t("host assets")} · e.g. {card.example_ip}
      </div>
    </Card>
  );
}

export default function InternalOpsPage() {
  const [data, setData] = React.useState<LateralOverview | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      void api
        .lateralOverview()
        .then((d) => alive && setData(d))
        .catch(() => {})
        .finally(() => alive && setLoading(false));
    load();
    const iv = setInterval(load, 20000);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, []);

  // reuse candidates: same principal seen on more than one domain
  const reuse = React.useMemo(() => {
    const seen = new Map<string, LateralCredential[]>();
    for (const c of data?.credentials ?? []) {
      if (!c.principal) continue;
      const list = seen.get(c.principal) ?? [];
      list.push(c);
      seen.set(c.principal, list);
    }
    const out: { principal: string; rows: LateralCredential[] }[] = [];
    for (const [principal, rows] of seen) {
      const domains = new Set(rows.map((r) => r.host || r.domain || ""));
      if (rows.length > 1 && domains.size > 1) out.push({ principal, rows });
    }
    return out;
  }, [data]);

  return (
    <div className="flex flex-col gap-4 p-4">
      <h1 className="flex items-center gap-2 text-lg font-semibold">
        <NetworkIcon className="size-4" />
        {t("Internal ops")}
        <span className="text-sm font-normal text-muted-foreground">{t("subnets, possession markers and credential reuse, from the global asset graph.")}</span>
      </h1>

      {loading ? <Loader2Icon className="size-4 animate-spin" /> : null}

      {/* subnet cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {(data?.subnets ?? []).map((c) => (
          <SubnetCard key={c.cidr} card={c} />
        ))}
        {!loading && (data?.subnets ?? []).length === 0 ? (
          <div className="text-sm text-muted-foreground">{t("No IP assets discovered yet.")}</div>
        ) : null}
      </div>

      {/* credential reuse */}
      <Card className="p-3">
        <div className="mb-2 text-sm font-semibold">{t("Credential reuse board")}</div>
        <div className="text-xs text-muted-foreground">
          {t("Same account name across different targets — the classic lateral path. References only; secrets stay encrypted.")}
        </div>
        <Table className="mt-2">
          <TableHeader>
            <TableRow>
              <TableHead>{t("User")}</TableHead>
              <TableHead>{t("Targets")}</TableHead>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Note")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {reuse.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="text-xs text-muted-foreground">
                  {t("No reuse pattern observed yet.")}
                </TableCell>
              </TableRow>
            ) : null}
            {reuse.map((r) => (
              <TableRow key={r.principal}>
                <TableCell className="text-sm font-medium">{r.principal}</TableCell>
                <TableCell className="text-xs">
                  <div className="flex flex-wrap gap-1">
                    {[...new Set(r.rows.map((x) => x.host || x.domain || ""))].map((d) => (
                      <Badge key={d} variant="outline" className="text-[10px]">
                        {d}
                      </Badge>
                    ))}
                  </div>
                </TableCell>
                <TableCell className="font-mono text-xs">{r.rows[0]?.task_id}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{r.rows[0]?.note || "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>

      {/* counters */}
      <div className="flex flex-wrap gap-4 text-sm text-muted-foreground">
        <span>
          {t("Shells")} <b className="text-foreground">{data?.shells_total ?? 0}</b> · {t("alive")}{" "}
          <b className="text-emerald-500">{data?.shells_alive ?? 0}</b>
        </span>
        <span>
          {t("Persistence")} <b className="text-foreground">{data?.persist_total ?? 0}</b> · {t("active")}{" "}
          <b className="text-amber-500">{data?.persist_active ?? 0}</b> · {t("removed")}{" "}
          <b className="text-emerald-500">{data?.persist_removed ?? 0}</b>
        </span>
      </div>
    </div>
  );
}
