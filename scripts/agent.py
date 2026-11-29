#!/usr/bin/env python3
"""Cursor / local helper for the unique ARTEX workbench API.

Loopback only. With ARTEX_LOCAL_NO_AUTH=1 (default on this workstation) no JWT
is required. Do not print tokens, passwords, or PAN.

Examples:
  python3 scripts/agent.py health
  python3 scripts/agent.py tasks
  python3 scripts/agent.py create --name 'CTF-X' --goal 'uid=0' --description 'scope...'
  python3 scripts/agent.py instruct 2603 --message 'next: persist then uid=0'
  python3 scripts/agent.py goal 2603 --text '拿 OS root'
  python3 scripts/agent.py control 2603 resume
  python3 scripts/agent.py assets --task 2603
  python3 scripts/agent.py findings --task 2603
  python3 scripts/agent.py foothold 2603
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("ARTEX_BASE", "http://127.0.0.1:18787").rstrip("/")
PREFIX = "/api/agent/v1"


def _req(method: str, path: str, body: dict | None = None, query: dict | None = None) -> object:
    url = BASE + path
    if query:
        url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None and v != ""})
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            if not raw:
                return {"status": resp.status}
            return json.loads(raw.decode())
    except urllib.error.HTTPError as e:
        err = e.read().decode(errors="replace")
        print(f"HTTP {e.code} {path}\n{err}", file=sys.stderr)
        sys.exit(1)


def _out(obj: object) -> None:
    json.dump(obj, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main() -> int:
    p = argparse.ArgumentParser(description="ARTEX agent API helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health")
    sub.add_parser("ready")
    sub.add_parser("stats")
    sub.add_parser("tasks")

    c = sub.add_parser("create")
    c.add_argument("--name", default="")
    c.add_argument("--description", required=True)
    c.add_argument("--goal", default="")
    c.add_argument("--timeout", type=int, default=0)
    c.add_argument("--seed", action="store_true", help="seed first intent so a worker starts immediately")

    g = sub.add_parser("get")
    g.add_argument("task")

    k = sub.add_parser("control")
    k.add_argument("task")
    k.add_argument("action", choices=["pause", "resume"])

    i = sub.add_parser("instruct")
    i.add_argument("task")
    i.add_argument("--message", required=True)

    goal = sub.add_parser("goal")
    goal.add_argument("task")
    goal.add_argument("--text", required=True)
    goal.add_argument("--vulnclass", default="")

    a = sub.add_parser("assets")
    a.add_argument("--task", default="")
    a.add_argument("--type", default="")
    a.add_argument("--limit", type=int, default=100)

    f = sub.add_parser("findings")
    f.add_argument("--task", default="")
    f.add_argument("--limit", type=int, default=100)

    fh = sub.add_parser("foothold")
    fh.add_argument("task")

    args = p.parse_args()

    if args.cmd == "health":
        _out(_req("GET", PREFIX + "/health"))
    elif args.cmd == "ready":
        _out(_req("GET", PREFIX + "/ready"))
    elif args.cmd == "stats":
        _out(_req("GET", PREFIX + "/stats"))
    elif args.cmd == "tasks":
        _out(_req("GET", PREFIX + "/tasks"))
    elif args.cmd == "create":
        body: dict = {
            "name": args.name,
            "description": args.description,
            "goal": args.goal,
            "timeout_seconds": args.timeout,
        }
        if args.seed:
            body["seed_first_intent"] = True
        _out(_req("POST", PREFIX + "/tasks", body))
    elif args.cmd == "get":
        _out(_req("GET", PREFIX + f"/tasks/{args.task}"))
    elif args.cmd == "control":
        _out(_req("POST", PREFIX + f"/tasks/{args.task}/control", {"action": args.action}))
    elif args.cmd == "instruct":
        _out(_req("POST", PREFIX + f"/tasks/{args.task}/instruct", {"message": args.message}))
    elif args.cmd == "goal":
        body = {"text": args.text}
        if args.vulnclass:
            body["vulnclass"] = args.vulnclass
        _out(_req("POST", PREFIX + f"/tasks/{args.task}/goals", body))
    elif args.cmd == "assets":
        if args.task:
            _out(_req("GET", PREFIX + f"/tasks/{args.task}/assets", query={"type": args.type, "limit": args.limit}))
        else:
            _out(_req("GET", PREFIX + "/assets", query={"type": args.type, "limit": args.limit}))
    elif args.cmd == "findings":
        if args.task:
            _out(_req("GET", PREFIX + f"/tasks/{args.task}/findings", query={"limit": args.limit}))
        else:
            _out(_req("GET", PREFIX + "/findings", query={"limit": args.limit}))
    elif args.cmd == "foothold":
        _out(_req("GET", PREFIX + f"/tasks/{args.task}/foothold"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
