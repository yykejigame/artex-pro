#!/usr/bin/env python3
"""FOFA MCP server for the ARTEX workbench (newline-delimited JSON-RPC 2.0).

Env:
  FOFA_KEYS   comma-separated card keys (first with quota wins)
  FOFA_BASE   default https://fofoapi.com
  ARTEX_API   default http://127.0.0.1:18787

Tools:
  fofa_status                 -> per-key quota
  fofa_search                 -> raw search, returns hosts/domains/titles
  fofa_import                 -> search then insert root_domain assets into a task
  fofa_import_wp              -> preset WP + Rank Math + WP Rocket query import
  fofa_wp_queries             -> preset category queries for the shell campaign
"""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("FOFA_BASE", "https://fofoapi.com").rstrip("/")
KEYS = [k.strip() for k in os.environ.get("FOFA_KEYS", "").split(",") if k.strip()]
ARTEX = os.environ.get("ARTEX_API", "http://127.0.0.1:18787").rstrip("/")
STATE = os.environ.get("FOFA_STATE", "/tmp/fofa_mcp_state.json")

WP = 'app="WordPress"'
RM = 'body="seo-by-rank-math"'
ROCKET = 'body="wp-rocket"'

# industry buckets; keep them in one place so the skill and tools agree
CATEGORIES = {
    "bank": '(title="银行" || title="bank")',
    "finance": '(title="金融" || title="理财" || title="证券" || title="基金" || title="finance" || title="fintech")',
    "gov": '(title="政府" || title="政务" || title="gov.cn")',
    "novel": '(title="小说" || title="novel" || body="小说阅读")',
    "image": '(title="图片" || title="壁纸" || title="gallery" || title="photo")',
    "movie": '(title="电影" || title="影视" || title="movie" || title="film")',
    "source": '(title="源码" || title="源代码" || title="source code" || body="源码")',
}
PRESETS = {
    "wp": WP,
    "wp_rankmath": WP + " && " + RM,
    "wp_rankmath_rocket": WP + " && " + RM + " && " + ROCKET,
    "wp_7_1_5": WP + ' && body="wp-embed.min.js?ver=7.1.5"',
}
for _n, _c in CATEGORIES.items():
    PRESETS["wp_rankmath_rocket_" + _n] = PRESETS["wp_rankmath_rocket"] + " && " + _c
    PRESETS["wp_rankmath_" + _n] = PRESETS["wp_rankmath"] + " && " + _c

_tokens = {}
_active = 0


def _load():
    global _active
    try:
        d = json.load(open(STATE))
        _active = int(d.get("active", 0)) % max(1, len(KEYS))
        _tokens.update(d.get("tokens", {}))
    except Exception:
        pass


def _save():
    try:
        json.dump({"active": _active, "tokens": _tokens}, open(STATE, "w"))
    except Exception:
        pass


def _http(method, url, params=None, body=None, headers=None, timeout=60):
    if params:
        url += "?" + urllib.parse.urlencode(params)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                 "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    req.add_header("Accept", "application/json, text/plain, */*")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data:
        req.add_header("Content-Type", "application/json")
    last = None
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429) and attempt < 4:
                time.sleep(3 * (attempt + 1))
                continue
            raise
    raise last


def login(idx=None):
    global _active
    if not KEYS:
        raise RuntimeError("FOFA_KEYS is empty")
    idx = _active if idx is None else idx % len(KEYS)
    key = KEYS[idx]
    if key in _tokens:
        return _tokens[key], key
    d = _http("POST", BASE + "/api/auth/login", body={"key_value": key}, timeout=30)
    if not d.get("success"):
        raise RuntimeError("fofa login failed: %s" % d.get("errmsg"))
    _tokens[key] = d["token"]
    _save()
    return d["token"], key


def call_fofa(path, params, retry_keys=True):
    global _active
    last = None
    n = len(KEYS)
    start = _active
    for step in range(n if retry_keys else 1):
        idx = (start + step) % n
        try:
            tok, key = login(idx)
            d = _http("GET", BASE + path, params=params,
                      headers={"Authorization": "Bearer " + tok}, timeout=90)
            if d.get("error"):
                raise RuntimeError("fofa: %s" % d.get("errmsg"))
            _active = idx
            _save()
            return d, key
        except Exception as e:
            last = e
            msg = str(e)
            if "次数已用完" in msg or "-200" in msg or "账号无效" in msg:
                _tokens.pop(KEYS[idx], None)
                _active = (idx + 1) % n
                _save()
                continue
            raise
    raise last or RuntimeError("no usable FOFA key")


def search(query, size=100, page=1, fields="host,domain,title,server"):
    size = max(1, min(int(size), 1000))
    d, _ = call_fofa("/api/v1/search/all", {
        "qbase64": base64.b64encode(query.encode()).decode(),
        "size": size, "page": int(page), "fields": fields})
    return d


def insert_assets(task_id, domains, typ="root_domain", timeout=20):
    inserted = 0
    errors = []
    for i in range(0, len(domains), 200):
        chunk = [{"type": typ, "domain": d} for d in domains[i:i + 200]]
        try:
            r = _http("POST", ARTEX + "/api/assets",
                      body={"task_id": int(task_id), "assets": chunk}, timeout=timeout)
            inserted += len(r.get("results") or [])
            for e in (r.get("errors") or [])[:5]:
                errors.append(e)
        except Exception as e:
            errors.append(str(e)[:200])
    return inserted, errors


def host_domains(rows):
    out = []
    for row in rows:
        host = (row[0] if row else "") or ""
        dom = (row[1] if len(row) > 1 else "") or ""
        h = urllib.parse.urlsplit(host).hostname if host.startswith("http") else host.split(":")[0]
        d = (h or dom or "").strip().lower().rstrip(".")
        if d:
            out.append(d)
    return out


def tool_status(_args):
    res = []
    for i, k in enumerate(KEYS):
        try:
            tok, _ = login(i)
            u = _http("GET", BASE + "/api/auth/userinfo",
                      headers={"Authorization": "Bearer " + tok}, timeout=20)
            data = u.get("data") or {}
            res.append({"key": k[:8] + "...", "status": data.get("status_text"),
                        "remaining_api_calls": data.get("remaining_api_calls"),
                        "remaining_item_count": data.get("remaining_item_count")})
        except Exception as e:
            res.append({"key": k[:8] + "...", "error": str(e)[:160]})
    return {"success": True, "keys": res, "active": _active}


def tool_search(a):
    d = search(a["query"], a.get("size", 100), a.get("page", 1),
               a.get("fields", "host,domain,title,server"))
    rows = d.get("results") or []
    return {"success": True, "total": d.get("size"), "page": d.get("page"),
            "count": len(rows), "query": d.get("query"),
            "results": rows[:a.get("max_rows", 200)]}


def tool_import(a):
    d = search(a["query"], a.get("size", 1000), a.get("page", 1))
    doms = list(dict.fromkeys(host_domains(d.get("results") or [])))
    ins, errs = insert_assets(a["task_id"], doms)
    total = d.get("size") or 0
    page = int(a.get("page", 1))
    return {"success": True, "total": total, "page": page,
            "found": len(doms), "inserted": ins, "errors": errs[:5],
            "next_page": page + 1 if page * int(a.get("size", 1000)) < total else None,
            "sample": doms[:10]}


def tool_import_wp(a):
    q = PRESETS.get(a.get("preset", "wp_rankmath_rocket"), PRESETS["wp_rankmath_rocket"])
    if a.get("category"):
        q = PRESETS["wp_rankmath_rocket_" + a["category"]]
    if a.get("query"):
        q = a["query"]
    a = dict(a, query=q)
    out = tool_import(a)
    out["query"] = q
    return out


def tool_presets(_a):
    return {"success": True, "presets": PRESETS, "categories": CATEGORIES}


TOOLS = [
    {"name": "fofa_status", "description": "FOFA card keys quota/status.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "fofa_search", "description": "FOFA search. Use app=\"WordPress\" && body=\"seo-by-rank-math\" && body=\"wp-rocket\". Returns host/domain/title/server rows.",
     "inputSchema": {"type": "object", "properties": {
         "query": {"type": "string"}, "size": {"type": "integer", "default": 100},
         "page": {"type": "integer", "default": 1},
         "fields": {"type": "string", "default": "host,domain,title,server"}},
         "required": ["query"]}},
    {"name": "fofa_import", "description": "Search and insert root_domain assets into an existing ARTEX task. Feeds the batch scanner.",
     "inputSchema": {"type": "object", "properties": {
         "task_id": {"type": "integer"}, "query": {"type": "string"},
         "size": {"type": "integer", "default": 1000},
         "page": {"type": "integer", "default": 1}},
         "required": ["task_id", "query"]}},
    {"name": "fofa_import_wp", "description": "Preset WP target collection: WordPress + Rank Math + WP Rocket (highest RCE hit rate). Set category to bank/finance/gov/novel/image/movie/source to narrow.",
     "inputSchema": {"type": "object", "properties": {
         "task_id": {"type": "integer"}, "category": {"type": "string"},
         "preset": {"type": "string", "default": "wp_rankmath_rocket"},
         "query": {"type": "string"}, "size": {"type": "integer", "default": 1000},
         "page": {"type": "integer", "default": 1}},
         "required": ["task_id"]}},
    {"name": "fofa_wp_queries", "description": "List preset FOFA queries and industry buckets used by the WP shell campaign.",
     "inputSchema": {"type": "object", "properties": {}}},
]
HANDLERS = {"fofa_status": tool_status, "fofa_search": tool_search,
            "fofa_import": tool_import, "fofa_import_wp": tool_import_wp,
            "fofa_wp_queries": tool_presets}


def reply(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    _load()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        rid = req.get("id")
        method = req.get("method")
        if rid is None:
            continue  # notification
        try:
            if method == "initialize":
                result = {"protocolVersion": "2024-11-05",
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "fofa", "version": "1.0"}}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                p = req.get("params") or {}
                name = p.get("name")
                fn = HANDLERS.get(name)
                if not fn:
                    raise RuntimeError("unknown tool " + str(name))
                out = fn(p.get("arguments") or {})
                result = {"content": [{"type": "text",
                                       "text": json.dumps(out, ensure_ascii=False)}]}
            elif method == "ping":
                result = {}
            else:
                raise RuntimeError("unknown method " + str(method))
            reply({"jsonrpc": "2.0", "id": rid, "result": result})
        except Exception as e:
            reply({"jsonrpc": "2.0", "id": rid,
                   "error": {"code": -32000, "message": str(e)[:400]}})


if __name__ == "__main__":
    main()
