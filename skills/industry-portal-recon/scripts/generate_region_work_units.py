#!/usr/bin/env python3
"""生成「省 × 行业」工作单元矩阵，供 Agent 按格推进（市/县由 Agent 知识库下钻）。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "provinces.json"


def main() -> int:
    if not DATA.is_file():
        print(f"missing {DATA}", file=sys.stderr)
        return 1
    spec = json.loads(DATA.read_text(encoding="utf-8"))
    provinces = spec["provinces"]
    industries = spec["industries"]
    units = []
    for p in provinces:
        for ind in industries:
            units.append(
                {
                    "unit_id": f"{p['code']}-{ind['key']}",
                    "province_code": p["code"],
                    "province_name": p["name"],
                    "province_tier": p.get("tier", "province"),
                    "industry": ind["key"],
                    "industry_label": ind["label"],
                    "status": "pending",
                    "instructions": (
                        f"在「{p['name']}」范围内，针对「{ind['label']}」："
                        "① 用知识库列出该省下主要地级市（直辖市可视为单市）；"
                        "② 每市再列区县（镇/街道仅在医院场景按需）；"
                        "③ 每级写出你确信的机构名称与猜测官网 URL（edu.cn / gov.cn / 医院主域）；"
                        "④ 全部候选必须 batch_probe_sites 核实，只 persist 可达；"
                        "⑤ 本格完成后 record_fact 写「省-行业-入库数/候选数」。"
                    ),
                }
            )
    out = {
        "meta": {
            "total_units": len(units),
            "provinces": len(provinces),
            "industries": len(industries),
            "strategy": "admin_region × industry × kb_url → batch_probe",
        },
        "units": units,
    }
    json.dump(out, sys.stdout, ensure_ascii=False, indent=2)
    print(file=sys.stderr)
    print(f"# work units: {len(units)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())