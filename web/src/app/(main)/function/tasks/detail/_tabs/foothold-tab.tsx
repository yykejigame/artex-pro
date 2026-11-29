"use client";

import * as React from "react";

import Link from "next/link";

import {
  ChevronRightIcon,
  CrownIcon,
  DatabaseIcon,
  ExternalLinkIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldIcon,
  Trash2Icon,
  UsersIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { FootholdAccessLevel, FootholdCompromisedAsset, FootholdSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

const LEVEL_META: Record<FootholdAccessLevel, { label: string; cls: string; rank: number }> = {
  root: { label: "OS Root / 域管", cls: "bg-red-100 text-red-700 border-red-200", rank: 6 },
  admin: { label: "后台超管 / 接管", cls: "bg-orange-100 text-orange-700 border-orange-200", rank: 5 },
  exec: { label: "命令执行", cls: "bg-amber-100 text-amber-700 border-amber-200", rank: 4 },
  write: { label: "文件写", cls: "bg-yellow-100 text-yellow-700 border-yellow-200", rank: 3 },
  credential: { label: "凭据", cls: "bg-sky-100 text-sky-700 border-sky-200", rank: 2 },
  read: { label: "只读泄露", cls: "bg-slate-100 text-slate-600 border-slate-200", rank: 1 },
};

const LEVEL_OPTIONS: FootholdAccessLevel[] = ["read", "credential", "write", "exec", "admin", "root"];

function LevelBadge({ level }: { level: FootholdAccessLevel }) {
  const m = LEVEL_META[level] ?? LEVEL_META.read;
  return <span className={cn("rounded border px-1.5 py-0.5 text-xs font-medium", m.cls)}>{m.label}</span>;
}

function StatCard({
  icon,
  value,
  label,
  accent,
}: {
  icon: React.ReactNode;
  value: React.ReactNode;
  label: string;
  accent?: boolean;
}) {
  return (
    <Card>
      <CardContent className="flex items-center gap-3 p-4">
        <div className={cn("rounded-md p-2", accent ? "bg-orange-100 text-orange-600" : "bg-muted text-muted-foreground")}>
          {icon}
        </div>
        <div className="min-w-0">
          <div className="text-2xl font-semibold leading-none">{value}</div>
          <div className="mt-1 truncate text-xs text-muted-foreground">{label}</div>
        </div>
      </CardContent>
    </Card>
  );
}

function fmt(n: number): string {
  return n >= 10000 ? `${(n / 10000).toFixed(n % 10000 === 0 ? 0 : 1)}万` : String(n);
}

export function FootholdTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<FootholdSummary | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [recordOpen, setRecordOpen] = React.useState(false);
  const [detailAsset, setDetailAsset] = React.useState<FootholdCompromisedAsset | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.foothold(taskId));
    } catch (e) {
      toast.error(`加载战果影响失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const onExpand = async (kind: string, value: string, reason: string) => {
    try {
      await api.expandFoothold(taskId, kind, value, reason);
      toast.success(`已把 ${value} 纳入测试范围`);
      void load();
    } catch (e) {
      toast.error(`纳入范围失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const onDeleteImpact = async (id: number) => {
    try {
      await api.deleteFootholdImpact(taskId, id);
      void load();
    } catch (e) {
      toast.error(`删除失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  if (loading && !data) {
    return (
      <div className="flex items-center justify-center py-16">
        <Spinner />
      </div>
    );
  }
  if (!data) return null;

  const hasAnything = data.finding_count > 0 || data.impacts.length > 0;

  return (
    <div className="flex flex-col gap-5">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold">战果与横向</h3>
          <p className="text-xs text-muted-foreground">
            已拿下的立足点影响面预览（possession 由发现自动推导，量化影响为人工记录；只存计数与引用，不含明文凭据）
          </p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => void load()}>
            <RefreshCwIcon className="size-4" /> 刷新
          </Button>
          <Button size="sm" onClick={() => setRecordOpen(true)}>
            <PlusIcon className="size-4" /> 记录影响
          </Button>
        </div>
      </div>

      {!hasAnything ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>还没有战果</EmptyTitle>
            <EmptyDescription>任务产出发现或你手动记录影响后，这里会汇总已控资产与可拓展的下一跳。</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <StatCard
              accent
              icon={<CrownIcon className="size-5" />}
              value={data.admins_compromised}
              label="接管的管理员"
            />
            <StatCard icon={<UsersIcon className="size-5" />} value={fmt(data.users_affected)} label="可波及用户" />
            <StatCard icon={<DatabaseIcon className="size-5" />} value={fmt(data.records_affected)} label="可波及数据条数" />
            <StatCard
              icon={<ShieldIcon className="size-5" />}
              value={data.top_level ? <LevelBadge level={data.top_level} /> : "—"}
              label="最高权限"
            />
          </div>

          {data.levels.length > 0 && (
            <Card>
              <CardContent className="p-4">
                <div className="mb-3 text-xs font-medium text-muted-foreground">已控资产按权限分布</div>
                <div className="flex flex-wrap gap-2">
                  {data.levels.map((b) => (
                    <div key={b.level} className="flex items-center gap-1.5">
                      <LevelBadge level={b.level} />
                      <span className="text-sm font-semibold">{b.count}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {data.compromised_assets.length > 0 && (
            <Card>
              <CardContent className="p-0">
                <div className="border-b px-4 py-3 text-xs font-medium text-muted-foreground">
                  已控资产（{data.compromised_assets.length}）
                </div>
                <div className="divide-y">
                  {data.compromised_assets.slice(0, 50).map((a) => (
                    <button
                      type="button"
                      key={a.asset_id}
                      onClick={() => setDetailAsset(a)}
                      className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm hover:bg-accent/40"
                    >
                      <LevelBadge level={a.level} />
                      <span className="min-w-0 flex-1 truncate font-mono text-xs">{a.label || `资产 #${a.asset_id}`}</span>
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {a.type}
                      </Badge>
                      <span className="shrink-0 text-xs text-muted-foreground">{a.finding_ids.length} 个发现</span>
                      <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
                    </button>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardContent className="p-0">
              <div className="border-b px-4 py-3 text-xs font-medium text-muted-foreground">
                可拓展的下一跳（{data.candidates.length}）— 从战果可达、人工确认后进入测试范围
              </div>
              {data.candidates.length === 0 ? (
                <p className="px-4 py-6 text-center text-xs text-muted-foreground">
                  还没有下一跳。记录影响时填写「下一跳可达资产」（如泄露管理员后可达的后台域名、DB 主机），这里会列出候选。
                </p>
              ) : (
                <div className="divide-y">
                  {data.candidates.map((c, i) => (
                    <div key={`${c.value}-${i}`} className="flex items-center gap-3 px-4 py-2.5 text-sm">
                      <span className="min-w-0 flex-1 truncate font-mono text-xs">{c.value}</span>
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {c.kind}
                      </Badge>
                      <span className="hidden shrink-0 text-xs text-muted-foreground sm:inline">{c.reason}</span>
                      {c.in_scope ? (
                        <Badge variant="secondary" className="shrink-0 text-[10px]">
                          已在范围
                        </Badge>
                      ) : c.kind === "target" ? (
                        <Badge variant="outline" className="shrink-0 text-[10px] text-muted-foreground">
                          子系统·参考
                        </Badge>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          className="shrink-0"
                          onClick={() => void onExpand(c.kind, c.value, c.reason)}
                        >
                          纳入范围
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          {data.impacts.length > 0 && (
            <Card>
              <CardContent className="p-0">
                <div className="border-b px-4 py-3 text-xs font-medium text-muted-foreground">
                  影响记录（{data.impacts.length}）
                </div>
                <div className="divide-y">
                  {data.impacts.map((im) => (
                    <div key={im.id} className="flex items-center gap-3 px-4 py-2.5 text-sm">
                      <LevelBadge level={im.access_level} />
                      <span className="min-w-0 flex-1 truncate">{im.label || "（无标签）"}</span>
                      {im.admins_count > 0 && (
                        <span className="shrink-0 text-xs text-muted-foreground">管理员 {im.admins_count}</span>
                      )}
                      {im.users_affected > 0 && (
                        <span className="shrink-0 text-xs text-muted-foreground">用户 {fmt(im.users_affected)}</span>
                      )}
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 shrink-0"
                        onClick={() => void onDeleteImpact(im.id)}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </>
      )}

      <Sheet open={detailAsset !== null} onOpenChange={(o) => !o && setDetailAsset(null)}>
        <SheetContent className="flex w-full flex-col gap-0 sm:max-w-lg">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              {detailAsset && <LevelBadge level={detailAsset.level} />}
              <span className="min-w-0 truncate font-mono text-sm">
                {detailAsset?.label || (detailAsset ? `资产 #${detailAsset.asset_id}` : "")}
              </span>
            </SheetTitle>
            <SheetDescription>
              {detailAsset?.type} · 该资产由下列 {detailAsset?.finding_ids.length ?? 0} 个发现撑起，点任意发现查看详情
            </SheetDescription>
          </SheetHeader>
          <div className="flex-1 overflow-y-auto px-4 pb-4">
            <div className="divide-y rounded-md border">
              {detailAsset?.finding_ids.map((fid) => {
                const brief = data.findings[fid];
                return (
                  <Link
                    key={fid}
                    href={`/function/findings/detail?id=${fid}&context_task=${taskId}`}
                    className="flex items-center gap-3 px-3 py-2.5 text-sm hover:bg-accent/40"
                  >
                    {brief && <LevelBadge level={brief.level} />}
                    <span className="min-w-0 flex-1 truncate">
                      {brief?.name || brief?.vulnclass || `发现 #${fid}`}
                    </span>
                    {brief?.severity && (
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {brief.severity}
                      </Badge>
                    )}
                    <ExternalLinkIcon className="size-3.5 shrink-0 text-muted-foreground" />
                  </Link>
                );
              })}
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <RecordImpactDialog
        open={recordOpen}
        onOpenChange={setRecordOpen}
        onSubmit={async (body) => {
          try {
            await api.recordFootholdImpact(taskId, body);
            toast.success("已记录影响");
            setRecordOpen(false);
            void load();
          } catch (e) {
            toast.error(`记录失败：${e instanceof Error ? e.message : String(e)}`);
          }
        }}
      />
    </div>
  );
}

function RecordImpactDialog({
  open,
  onOpenChange,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSubmit: (body: {
    access_level: FootholdAccessLevel;
    label: string;
    admins_count?: number;
    users_affected?: number;
    records_affected?: number;
    reachable?: string[];
    pointer?: string;
  }) => Promise<void>;
}) {
  const [level, setLevel] = React.useState<FootholdAccessLevel>("admin");
  const [label, setLabel] = React.useState("");
  const [admins, setAdmins] = React.useState("");
  const [users, setUsers] = React.useState("");
  const [records, setRecords] = React.useState("");
  const [reachable, setReachable] = React.useState("");
  const [pointer, setPointer] = React.useState("");

  React.useEffect(() => {
    if (open) {
      setLevel("admin");
      setLabel("");
      setAdmins("");
      setUsers("");
      setRecords("");
      setReachable("");
      setPointer("");
    }
  }, [open]);

  const submit = () => {
    if (!label.trim()) {
      toast.error("请填写脱敏标签（如「后台超管会话」），不要填明文口令");
      return;
    }
    void onSubmit({
      access_level: level,
      label: label.trim(),
      admins_count: Number(admins) || 0,
      users_affected: Number(users) || 0,
      records_affected: Number(records) || 0,
      reachable: reachable
        .split(/[\n,，]/)
        .map((s) => s.trim())
        .filter(Boolean),
      pointer: pointer.trim(),
    });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>记录战果影响</DialogTitle>
          <DialogDescription>只存计数与引用。严禁填写明文口令 / token / 私钥 / 手机号。</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="grid gap-1.5">
            <Label className="text-xs">权限等级</Label>
            <NativeSelect value={level} onChange={(e) => setLevel(e.target.value as FootholdAccessLevel)}>
              {LEVEL_OPTIONS.map((l) => (
                <NativeSelectOption key={l} value={l}>
                  {LEVEL_META[l].label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">脱敏标签</Label>
            <Input placeholder="如：后台超管会话 / 生产DB口令" value={label} onChange={(e) => setLabel(e.target.value)} />
          </div>
          <div className="grid grid-cols-3 gap-2">
            <div className="grid gap-1.5">
              <Label className="text-xs">接管管理员</Label>
              <Input type="number" min={0} value={admins} onChange={(e) => setAdmins(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">波及用户</Label>
              <Input type="number" min={0} value={users} onChange={(e) => setUsers(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">波及数据</Label>
              <Input type="number" min={0} value={records} onChange={(e) => setRecords(e.target.value)} />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">下一跳可达资产（逗号/换行分隔）</Label>
            <Input
              placeholder="如：admin.jk.example.com, 10.0.0.5, RDS"
              value={reachable}
              onChange={(e) => setReachable(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">证据指针（落盘路径 / finding 引用，非明文）</Label>
            <Input placeholder="如：i10631/config.yaml 或 finding #676" value={pointer} onChange={(e) => setPointer(e.target.value)} />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button onClick={submit}>记录</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
