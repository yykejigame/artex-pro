"use client";

import * as React from "react";

import { BookOpenIcon, Loader2Icon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { KBEntry, KBStats } from "@/lib/types";

function typeBadge(typ: string) {
  const map: Record<string, { cls: string; label: string }> = {
    ammo: { cls: "bg-red-500/15 text-red-500", label: "ammo" },
    playbook: { cls: "bg-blue-500/15 text-blue-500", label: "playbook" },
    negative: { cls: "bg-zinc-500/15 text-zinc-500", label: "negative" },
  };
  const m = map[typ] ?? { cls: "bg-muted text-muted-foreground", label: typ };
  return <Badge className={`text-[10px] ${m.cls}`}>{m.label}</Badge>;
}

export default function KBPage() {
  const [stats, setStats] = React.useState<KBStats | null>(null);
  const [q, setQ] = React.useState("");
  const [typ, setTyp] = React.useState("all");
  const [entries, setEntries] = React.useState<KBEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [draft, setDraft] = React.useState({ code: "", title: "", type: "ammo", category: "", body_md: "" });
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [st, list] = await Promise.all([
        api.kbStats(),
        api.kbSearchLocal(q.trim(), typ === "all" ? undefined : typ, undefined, 200),
      ]);
      setStats(st);
      setEntries(list.results);
    } catch (err) {
      setNote((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [q, typ]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function create() {
    if (!draft.title.trim()) {
      setNote(t("title is required"));
      return;
    }
    const code = draft.code.trim() || draft.title.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80);
    try {
      await api.kbCreate({ ...draft, code });
      setCreating(false);
      setDraft({ code: "", title: "", type: "ammo", category: "", body_md: "" });
      await load();
    } catch (err) {
      setNote((err as Error).message);
    }
  }

  async function remove(code: string) {
    try {
      await api.kbDelete(code);
      await load();
    } catch (err) {
      setNote((err as Error).message);
    }
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <BookOpenIcon className="size-4" />
          {t("Arsenal KB")}
        </h1>
        {stats ? (
          <div className="flex flex-wrap gap-3 text-sm text-muted-foreground">
            <span>
              <b className="text-foreground">{stats.total}</b> {t("entries")}
            </span>
            <span>
              <b className="text-foreground">{stats.verified}</b> {t("verified")}
            </span>
            <span>
              <b className="text-foreground">{stats.reuse_total}</b> {t("reuse_total")}
            </span>
            <span>
              <b className="text-foreground">{stats.negative}</b> {t("negative intel")}
            </span>
          </div>
        ) : null}
        <div className="ml-auto">
          <Button size="sm" variant="outline" onClick={() => setCreating(!creating)}>
            <PlusIcon className="size-3.5" /> {t("New entry")}
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <form
          className="flex flex-1 items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void load();
          }}
        >
          <Input className="max-w-md flex-1" placeholder={t("Search arsenal…")} value={q} onChange={(e) => setQ(e.target.value)} />
          <Button type="submit" size="sm" variant="outline">
            <SearchIcon className="size-3.5" />
          </Button>
        </form>
        <Select value={typ} onValueChange={(v) => setTyp(v)}>
          <SelectTrigger className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All types")}</SelectItem>
            <SelectItem value="ammo">ammo</SelectItem>
            <SelectItem value="playbook">playbook</SelectItem>
            <SelectItem value="negative">negative</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {creating ? (
        <Card className="flex flex-col gap-2 p-3">
          <div className="flex flex-wrap gap-2">
            <Input className="w-72" placeholder={t("Title")} value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
            <Input className="w-40" placeholder={t("Category")} value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })} />
            <Select value={draft.type} onValueChange={(v) => setDraft({ ...draft, type: v })}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ammo">ammo</SelectItem>
                <SelectItem value="playbook">playbook</SelectItem>
                <SelectItem value="negative">negative</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <textarea
            className="min-h-24 rounded-md border bg-background p-2 text-sm"
            placeholder={t("Body (markdown)")}
            value={draft.body_md}
            onChange={(e) => setDraft({ ...draft, body_md: e.target.value })}
          />
          <div className="flex gap-2">
            <Button size="sm" onClick={() => void create()}>
              {t("Save")}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setCreating(false)}>
              {t("Cancel")}
            </Button>
          </div>
        </Card>
      ) : null}
      {note ? <div className="text-sm text-destructive">{note}</div> : null}

      <div className="flex flex-col gap-2">
        {loading ? (
          <Loader2Icon className="size-4 animate-spin" />
        ) : entries.length === 0 ? (
          <div className="text-sm text-muted-foreground">
            {t("Empty arsenal — entries are auto-backfilled when a finding is confirmed or a retest reproduces.")}
          </div>
        ) : null}
        {entries.map((e) => (
          <Card key={e.code} className="p-3">
            <div className="flex flex-wrap items-center gap-2">
              {typeBadge(e.type)}
              <button
                type="button"
                className="text-sm font-medium hover:underline"
                onClick={() => setExpanded(expanded === e.code ? null : e.code)}
              >
                {e.title}
              </button>
              {e.verified ? <Badge className="bg-emerald-500/15 text-[10px] text-emerald-600">✓ {t("verified")}</Badge> : null}
              <Badge variant="outline" className="text-[10px]">
                ×{e.hit_count}
              </Badge>
              {e.category ? <span className="text-xs text-muted-foreground">{e.category}</span> : null}
              {e.asset_target ? <span className="text-xs text-muted-foreground">· {e.asset_target}</span> : null}
              <div className="ml-auto">
                <Button size="sm" variant="ghost" onClick={() => void remove(e.code)}>
                  <Trash2Icon className="size-3" />
                </Button>
              </div>
            </div>
            {expanded === e.code ? (
              <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-muted/40 p-2 text-xs">{e.body_md || "—"}</pre>
            ) : (
              <p className="mt-1 line-clamp-1 text-xs text-muted-foreground">{e.body_md}</p>
            )}
          </Card>
        ))}
      </div>
    </div>
  );
}
