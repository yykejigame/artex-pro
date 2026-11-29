#!/usr/bin/env python3
"""从 crt.sh 等公开源采集候选域名（不依赖 web_search），输出 batch_probe 用的 JSON。"""
from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.parse
import urllib.request
from collections import OrderedDict

PROXY = None  # 由环境 HTTP(S)_PROXY 提供


def is_china_domain(dom: str) -> bool:
    d = dom.lower()
    if d.endswith(".edu.cn") or d.endswith(".ac.cn") or d.endswith(".gov.cn"):
        return True
    if not d.endswith(".cn"):
        return False
    # 常见教育机构二级域
    if any(x in d for x in (".edu.", "school", "xyey", "zx", "zxx", "university", "college")):
        return True
    if any(x in d for x in ("hospital", "yiyuan", "yy", "ylw", "2yuan", "人民医院", "中医")):
        return True
    return False


def fetch_crt(query: str, timeout: int = 300) -> list[str]:
    q = urllib.parse.quote(query, safe="")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"})
    ctx = ssl.create_default_context()
    handlers = []
    proxy = (
        __import__("os").environ.get("HTTPS_PROXY")
        or __import__("os").environ.get("https_proxy")
        or __import__("os").environ.get("ALL_PROXY")
    )
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers, urllib.request.HTTPSHandler(context=ctx))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    out: list[str] = []
    for row in data:
        nv = row.get("name_value") or row.get("common_name") or ""
        for part in re.split(r"[\n\r\s]+", nv):
            part = part.strip().lower().lstrip("*.")
            if part and "." in part and not part.startswith("*"):
                out.append(part)
    return out


def classify(domain: str) -> str:
    d = domain.lower()
    if any(x in d for x in ("hospital", "yiyuan", "yy.", "yyh", "ylw", "2yuan", "医院")):
        return "hospital"
    if any(x in d for x in ("zx", "zxx", "zhongxue", "middle", "hszx", "gz", "highschool")):
        return "highschool"
    if any(
        x in d
        for x in (
            "univ",
            "university",
            ".u.edu",
            ".edu.cn",
            "ac.cn",
            "college",
            "vocational",
            "高职",
        )
    ):
        if "zx" in d or "zxx" in d:
            return "highschool"
        return "university"
    if d.endswith(".edu.cn"):
        return "university"
    return "other"


def main() -> int:
    queries = ["%.edu.cn", "%.ac.cn"]
    seen: OrderedDict[str, str] = OrderedDict()
    for q in queries:
        for attempt in range(2):
            try:
                for dom in fetch_crt(q):
                    if not is_china_domain(dom):
                        continue
                    if dom not in seen:
                        seen[dom] = classify(dom)
                break
            except Exception as e:
                print(f"# crt {q} attempt {attempt+1} failed: {e}", file=sys.stderr)

    sites = []
    for dom, cat in seen.items():
        if cat == "other":
            continue
        sites.append(
            {
                "name": f"[{cat}] {dom}",
                "url": f"https://{dom}/",
                "category": cat,
            }
        )

    payload = {"sites": sites, "meta": {"source": "crt.sh", "total": len(sites)}}
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=0)
    print(file=sys.stderr)
    print(f"# collected {len(sites)} categorized candidates", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())