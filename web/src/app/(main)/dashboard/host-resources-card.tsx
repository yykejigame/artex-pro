"use client";

import * as React from "react";

import { CpuIcon, HardDriveIcon, MemoryStickIcon } from "lucide-react";

import { Card } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { HostMetrics } from "@/lib/types";

function fmtBytes(b?: number) {
  if (!b) return "—";
  const gb = b / 1024 / 1024 / 1024;
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  return `${(b / 1024 / 1024).toFixed(0)} MB`;
}

// HostResourcesCard shows the machine the server runs on: cpu / memory / disk
// (local custom, mirrors the fork's dashboard). Polls /api/host/metrics.
export function HostResourcesCard() {
  const [m, setM] = React.useState<HostMetrics | null>(null);

  React.useEffect(() => {
    let alive = true;
    const tick = () =>
      void api
        .hostMetrics()
        .then((d) => alive && setM(d))
        .catch(() => {});
    tick();
    const iv = setInterval(tick, 5000);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, []);

  const bars: { label: string; icon: React.ReactNode; percent?: number; detail: string }[] = [
    {
      label: "CPU",
      icon: <CpuIcon className="size-3.5" />,
      percent: m?.cpu_percent,
      detail: m?.cpu_cores ? `${m.cpu_cores} cores` : "—",
    },
    {
      label: t("Memory"),
      icon: <MemoryStickIcon className="size-3.5" />,
      percent: m?.mem_percent,
      detail: `${fmtBytes(m?.mem_used)} / ${fmtBytes(m?.mem_total)}`,
    },
    {
      label: t("Disk"),
      icon: <HardDriveIcon className="size-3.5" />,
      percent: m?.disk_percent,
      detail: `${t("free")} ${fmtBytes(m?.disk_total && m?.disk_used ? m.disk_total - m.disk_used : undefined)}`,
    },
  ];

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-semibold">{t("Host resources")}</div>
        <div className="text-[10px] text-muted-foreground">
          {m?.hostname ? `${m.hostname} · ` : ""}
          {m?.uptime_seconds
            ? t("up {days}d {hours}h", { days: Math.floor(m.uptime_seconds / 86400), hours: Math.floor((m.uptime_seconds % 86400) / 3600) })
            : ""}
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-3">
        {bars.map((b) => (
          <div key={b.label} className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-medium">
                {b.icon}
                {b.label}
              </span>
              <span className="text-muted-foreground">{b.percent != null ? `${b.percent.toFixed(0)}%` : "—"}</span>
            </div>
            <Progress value={b.percent ?? 0} className="h-1.5" />
            <span className="text-[10px] text-muted-foreground">{b.detail}</span>
          </div>
        ))}
      </div>
    </Card>
  );
}
