#!/usr/bin/env python3
"""Approve in-scope ARTEX intercepts; deny/skip the rest. Localhost only."""
from __future__ import annotations

import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

BASE = os.environ.get("ARTEX_BASE", "http://127.0.0.1:18787")
ROOT = os.environ.get("ARTEX_HOME", os.path.expanduser("~/Workspace/ARTEX-merge-main"))
TOKEN_PATH = os.path.join(ROOT, ".intercept-token")
AUTH_PATH = os.path.join(ROOT, ".intercept-auth")
LOG_PATH = os.path.join(ROOT, "intercept-auto.log")
INTERVAL = int(os.environ.get("ARTEX_INTERCEPT_INTERVAL", "25"))
CTX = ssl._create_unverified_context()

SCOPE: dict[str, tuple[str, ...]] = {
    "1": ("uupay.com", "uupay.cc"),
    "2": ("cyberpay.link", "kasha.tech", "kasha.io", "kasha.live", "kasha.money"),
    "3": ("u3.com", "u3.ink", "x-card.co", "eyj.world", "duoduo.tv", "150.5.128.218"),
    "4": ("hyperpay.tech", "hpx.com", "hpynow.com", "hyperpay.me"),
    "5": (
        "qqlink.live",
        "qqlink.xin",
        "qqlink.io",
        "wallet8.cc",
        "wallet8.top",
        "188.239.11.127",
        "159.138.100.57",
        "166.108.234.87",
    ),
    "6": (
        "keepbit.com",
        "keepbit.xyz",
        "kbitpay.com",
        "keepotc.com",
        "keepotc.cc",
        "13.214.50.193",
        "54.179.186.134",
    ),
    "7": ("resai8.cc", "resai8.com", "jkhgstye.com", "leqiugd.com", "leqiuzj.com"),
    "8": (
        "dqiu.tv",
        "uqiu.com",
        "dnymrhz.com",
        "uqzhibo99.com",
        "qiutx.com",
    ),
    "2602": (
        "178zb.tv",
        "919zb.tv",
        "hiqiu.tv",
        "fmty9.app",
        "ttkq7.com",
        "crzb.com",
    ),
    # --- 2026-11 wave: 越南金融 ---
    "2638": ("baca-bank.vn",),
    "2641": ("ipay.vn", "119.82.137.210"),
    # --- 2026-11-29 wave0: 尼日利亚金融 CTF-SWIFT-20261123 ---
    "2672": ("fcmb.com",),
    "2673": ("fidelitybank.ng",),
    "2674": ("flutterwave.com", "213.175.211.140"),
    "2675": ("interswitchgroup.com", "41.223.145.206"),
    "2676": ("kuda.com", "inkuda.com", "20.26.48.144"),
    "2677": ("palmpay.com",),
    "2678": ("polarisbanklimited.com", "polarisbank.com"),
    "2679": ("stanbicibtc.com",),
    "2680": ("sterling.ng", "sterlingbank.ng"),
    "2681": ("ubagroup.com",),
    # --- 2026-11 CTF-QIUBA-20261128 ---
    "2682": ("qiuba.tv", "7bull.net", "qiu123.vip", "qiuba.vip"),
    # --- 2026-11-29 非洲支付池（wave.com 移动钱包） ---
    "2683": ("wave.com", "wave.com.sn", "wave.ci"),
    # --- 2026-12-10 wave: 巴西金融（CTF-VIRTUSINFO / AVANCARD 单站） ---
    "2670": ("virtusinfo.com.br", "virtusinfo.com", "18.230.82.134"),
    "2634": ("avancard.com.br",),
    # --- 2026-12-11 wave: 巴西支付网关 P1（operator 授权 recon→test） ---
    "2731": ("cielo.com.br", "vindi.com.br", "stone.com.br", "pagar.me"),
    "2732": ("cielo.com.br",),
    "2733": ("cggb.in", "cggb.net", "cggb.org", "ggb.bank.in", "jrgb.in", "jrgb.co.in"),
    "2734": ("twivchat.tw",),
}
QQLINK = SCOPE["5"]
KEEPBIT = SCOPE["6"]
NYQC = (
    "nyqc365.com",
    "fytzb.gov.cn",
    "fywangshi.com",
    "fyslsxh.com",
    "yuhuamach.com",
    "42.192.15.44",
)
READONLY_TOOLS = {
    "read",
    "ls",
    "glob",
    "grep",
    "readfile",
    "read_file",
}
READONLY_SHELL = re.compile(
    r"(?i)^\s*(?:(?:cd|pushd)\s+\S+\s*(?:&&|;)\s*)*"
    r"(?:cat|head|tail|less|more|type|get-content|gc|ls|dir|pwd|stat|file|wc|rg|grep|findstr|od|xxd|strings)\b"
    r"(?:[^;&|>`]*)\s*$"
)
THIRD_PARTY = ("wellsfargo.com", "ceo.wellsfargo.com")
US_CYBERPAY = re.compile(r"(^|[/.])cyberpay\.com(?!link)")
# /actuator/env、webshell/内存马/赛期维持 属合同鼓励，不再自动拒绝。
DOS = re.compile(
    r"\b(slowloris|forkbomb)\b|"
    r"rm\s+-rf\s+/(?:\s|$)|"
    r"dd\s+if=/dev/zero\b",
    re.I,
)
SPRAY = re.compile(r"\b(hydra|medusa|ncrack|patator|crowbar)\b", re.I)
HOST_RE = re.compile(
    r"(?:https?://|host\s*[:=]\s*|Host:\s*)([A-Za-z0-9._:-]+)|"
    r"\b(\d{1,3}(?:\.\d{1,3}){3})\b|"
    r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b",
    re.I,
)
NOISE = {
    "json",
    "http",
    "https",
    "localhost",
    "127.0.0.1",
    "content-type",
    "application",
    "users",
    "yykeji",
    "workspace",
    "artex",
}


def log(msg: str) -> None:
    line = f"{datetime.now().astimezone().isoformat(timespec='seconds')} {msg}"
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


def req(method: str, path: str, data: Any = None, token: str | None = None):
    body = None if data is None else json.dumps(data).encode()
    r = urllib.request.Request(BASE + path, data=body, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=20, context=CTX) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"error": raw[:300]}
        return e.code, parsed


def load_token() -> str:
    try:
        return open(TOKEN_PATH, encoding="utf-8").read().strip()
    except OSError:
        return ""


def save_token(tok: str) -> None:
    fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(tok.strip() + "\n")


def login_from_auth() -> str:
    try:
        raw = open(AUTH_PATH, encoding="utf-8").read().strip()
    except OSError:
        return ""
    user, _, pw = raw.partition(":")
    if not user or not pw:
        return ""
    st, body = req("POST", "/api/auth/login", {"username": user, "password": pw})
    tok = body.get("token") if isinstance(body, dict) else None
    if st == 200 and tok:
        save_token(tok)
        return tok
    log(f"login_fail status={st}")
    return ""


def auth_token() -> str:
    tok = load_token()
    if tok:
        st, _ = req("GET", "/api/intercept/pending", token=tok)
        if st == 200:
            return tok
        if st in (401, 403):
            log("token_expired")
    tok = login_from_auth()
    if tok:
        return tok
    log("no_token")
    return ""


def blob_of(item: dict) -> str:
    parts = [
        str(item.get("tool_name") or ""),
        str(item.get("agent_name") or ""),
        str(item.get("reason") or ""),
        str(item.get("task_id") or ""),
    ]
    inp = item.get("tool_input")
    if isinstance(inp, (dict, list)):
        parts.append(json.dumps(inp, ensure_ascii=False))
    else:
        parts.append(str(inp or ""))
    return "\n".join(parts).lower()


def hosts_of(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for m in HOST_RE.finditer(text):
        h = next((g for g in m.groups() if g), "")
        h = h.strip().strip("'\"").rstrip(".,;)/").lower().split(":")[0]
        if h and h not in seen:
            seen.add(h)
            found.append(h)
    return found


def in_markers(host: str, markers: tuple[str, ...]) -> bool:
    h = host.lower().split(":")[0]
    for m in markers:
        m = m.lower()
        if h == m or h.endswith("." + m):
            return True
    return False


def command_of(item: dict) -> str:
    inp = item.get("tool_input")
    if isinstance(inp, dict):
        return str(inp.get("command") or inp.get("cmd") or "")
    return ""


def classify(item: dict) -> tuple[str, str]:
    tid = str(item.get("task_id") or "")
    tool = str(item.get("tool_name") or "").split(":")[-1].strip().lower()
    cmd = command_of(item)
    if tool in READONLY_TOOLS:
        return "allow", "readonly_tool"
    if cmd and READONLY_SHELL.match(cmd):
        return "allow", "readonly_shell"
    blob = blob_of(item)
    hosts = hosts_of(blob)
    if any(in_markers(h, NYQC) for h in hosts):
        return "allow", "nyqc365_host"

    if any(tp in blob for tp in THIRD_PARTY) or any(in_markers(h, THIRD_PARTY) for h in hosts):
        return "deny", "third_party_wellsfargo"
    if US_CYBERPAY.search(blob):
        return "deny", "us_cyberpay.com"
    if DOS.search(blob):
        return "deny", "dos_or_destructive"
    if tid == "5" and any(in_markers(h, KEEPBIT) for h in hosts):
        return "deny", "qqlink_task_hit_keepbit"
    if tid == "6" and any(in_markers(h, QQLINK) for h in hosts):
        return "deny", "keepbit_task_hit_qqlink"

    if SPRAY.search(blob):
        scoped = [h for h in hosts if tid in SCOPE and in_markers(h, SCOPE[tid])]
        if hosts and not scoped:
            return "deny", "mass_spray_unrelated"
        if not hosts:
            return "skip", "spray_no_host"

    if tid in SCOPE:
        markers = SCOPE[tid]
        if hosts and any(in_markers(h, markers) for h in hosts):
            return "allow", f"in_scope_task_{tid}"
        foreign = [
            h
            for h in hosts
            if h not in NOISE and not h.endswith(".sh") and "." in h and not in_markers(h, markers)
        ]
        if not foreign:
            return "allow", f"task_{tid}_no_foreign_host"
        for other, marks in SCOPE.items():
            if other == tid or {tid, other} == {"5", "6"}:
                continue
            if any(in_markers(h, marks) for h in foreign):
                return "skip", f"task_{tid}_hit_other_contract"
        return "skip", f"task_{tid}_unknown_host"

    for tid2, marks in SCOPE.items():
        if any(in_markers(h, marks) for h in hosts):
            return "allow", f"host_matches_task_{tid2}"
    return "skip", "unknown_scope"


def drain(token: str) -> dict[str, int]:
    counts = {"allow": 0, "deny": 0, "skip": 0, "err": 0}
    st, body = req("GET", "/api/intercept/pending", token=token)
    if st != 200:
        log(f"pending_err status={st}")
        counts["err"] += 1
        return counts
    pending = body.get("pending") or []
    for item in pending:
        pid = item.get("id")
        action, reason = classify(item)
        tool = item.get("tool_name")
        tid = item.get("task_id")
        if action == "skip":
            counts["skip"] += 1
            log(f"skip id={pid} task={tid} tool={tool} why={reason}")
            continue
        decision = "allowed" if action == "allow" else "denied"
        st2, resp = req(
            "POST",
            f"/api/intercept/pending/{pid}/decide",
            {"decision": decision},
            token,
        )
        if st2 == 200:
            counts[action] += 1
            log(f"{action} id={pid} task={tid} tool={tool} why={reason}")
        elif st2 == 409:
            log(f"already id={pid}")
        else:
            counts["err"] += 1
            log(f"decide_err id={pid} status={st2} body={str(resp)[:160]}")
    return counts


def once() -> dict[str, int]:
    tok = auth_token()
    if not tok:
        return {"allow": 0, "deny": 0, "skip": 0, "err": 1}
    return drain(tok)


def main() -> int:
    if "--loop" in sys.argv:
        log(f"poller_start interval={INTERVAL}s base={BASE}")
        while True:
            try:
                once()
            except Exception as e:
                log(f"loop_err {type(e).__name__}: {e}")
            time.sleep(INTERVAL)
    print(json.dumps(once(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
