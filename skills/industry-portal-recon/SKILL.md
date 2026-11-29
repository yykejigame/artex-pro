---
name: industry-portal-recon
description: 按行政区划×行业用知识库生成候选官网，再 batch_probe 核实；兼用搜索引擎/CT 公开源。用户提到「所有高中/大学/医院」「省份市县」「行业网址」时启用。
---

# 行业门户 URL 搜集与初探

在**已授权、已写入任务范围**的前提下，把用户给出的行业清单（如：中国高中、大学、医院）变成**可达官网列表 + 初步技术指纹**，并写入资产图。

---

## 适用口令

- 「搜索中国所有高中 / 大学 / 医院…」
- 「列出这些行业的官网，只要可访问的」
- 「初探网站用什么程序跑的」

---

## 推荐思路：行政区划 × 行业 × 知识库候选 → 逐步核对

适用大规模「全中国」类目标（如 ≥1000 站）。**知识库只产候选 URL，不以记忆直接入库。**

### 0. 生成工作单元矩阵

```bash
python3 skills/industry-portal-recon/scripts/generate_region_work_units.py \
  > data/tasks/<TASK_ID>/region_work_units.json
```

得到 **34 省 × 3 行业 = 102** 个 `unit_id`（如 `YN-university`）。`data/provinces.json` 为省级种子；**市 / 县 / 镇**不预置，由 Agent 用知识库在该省内下钻。

### A. 单格执行（每省每行业一轮）

对每个 `pending` 的 unit：

1. **地理下钻（模型知识）**：列出该省主要 **地级市**；对每市列 **区县**（镇/街道仅在「医院」且确有需要时再加一层，避免空转）。
2. **行业实例（模型知识）**：在每个「省/市/县 + 行业」格子里，列出你确知的机构 **名称 + 猜测官网**（`*.edu.cn`、`*.gov.cn`、医院常见主域）。每条标注 `confidence`：`known`（训练集中常见全称/曾公开域名）/ `inferred`（据命名规律推断）。
3. **强制核实**：把所有候选 URL 进 `batch_probe_sites`（`only_reachable=true`，`persist_assets=true`）。**禁止**对未探测 URL 调用 `insert_assets`。
4. **纠偏**：探测失败但机构名可信 → 再试 `www`/无 www、http/https、上级合并页（如教育局 lista）；仍失败记 fact「候选不可达」、不写死否定全省。
5. **收口**：`record_fact` 写 `unit_id`、省、行业、候选数、可达入库数、典型技术栈一句。

### B. 与搜索 / CT 混用

| 来源 | 角色 |
|---|---|
| 知识库列举 | 主：补全「有牌子」的机构与域名猜测 |
| `web_search` | 补某市某县冷门校名、医院别名 |
| `collect_public_domains.py` | 批量 crt.sh 候选，与 knowledge 去重后探测 |

### C. 进度与 1000 站目标

- 用 `list_assets` + `task_id` 看本任务 `service` 总数；未 ≥1000 前持续下一 `unit`。
- Planner 可为每省派 1–3 条并行 intent（不同行业），Worker 按 unit 执行；**同一 URL 只探测一次**。

### D. 知识库使用红线

- 不把「我记得是」「一般是 xx.com」当已确认资产。
- 省级教育厅/卫健委 **目录页** 可作为 `WebFetch` 只读提取链接，再 `batch_probe`。
- 台湾 / 境外域名除非用户范围明确包含，否则跳过。

---

## 经典流程（搜索引擎优先，可与上表混用）

### 1. 拆意图

把用户句子拆成独立检索单元，例如：

| 用户表述 | 检索单元 |
|---|---|
| 高中、大学、医院 | 各一类，分开搜 |
| 中国 | 地域限定进查询词，不扩大未授权境外主体 |

每类至少 2–3 轮不同查询（官网站点、名录站、省级教育厅名单等），避免单 query 漏站。

### 2. 用搜索引擎收线索（不靠猜域名）

**当 `web_search` 未开、DDG 202、无 Brave/Tavily Key 时**：改用 Bash 跑公开源脚本（不碰未授权接口）：

```bash
source /Users/yykeji/Workspace/pentest-proxy/proxy_env.sh
python3 skills/industry-portal-recon/scripts/collect_public_domains.py > /tmp/candidates.json
```

从 JSON 的 `sites` 数组分批调用 `batch_probe_sites`（每批 ≤200，`persist_assets=true`）。分类字段在 `name` 前缀 `[highschool|university|hospital]`。

优先 `web_search`（系统已开时用配置的 Brave/Tavily 等），查询示例：

- `中国 高级中学 官方网站`
- `985 大学 官网 site:edu.cn`
- `三甲医院 官网 列表`

从摘要里提取**看起来像官网**的 URL：含 `edu.cn`、`gov.cn`、医院主域、学校主域；丢弃显然的聚合/SEO 垃圾站、下载站、未备案镜像。

### 3. 大模型整理 URL 表（结构化）

将各轮搜索结果合并成 JSON，供下一步探测：

```json
{
  "sites": [
    {"name": "某某中学", "url": "https://www.example.edu.cn"},
    {"name": "某某大学", "url": "https://www.university.edu.cn"}
  ]
}
```

规则：

- 同一机构只留**一条主站**（优先 https、根域或 `www`）。
- 不确定的 URL 可保留但 `name` 标注「待核实」。
- 单次交给 `batch_probe_sites` **不超过 200 条**；多了分批。

### 4. 批量可达性 + 指纹

调用内置工具 **`batch_probe_sites`**：

```json
{
  "sites": [ ... ],
  "only_reachable": true,
  "concurrency": 12,
  "persist_assets": true,
  "related_to_task": true
}
```

含义：

- 只保留 HTTP 探测认为**可达**的（2xx/3xx；少数 4xx 带正文会标为需复核）。
- 返回 `title`、`server`、`technologies`（CMS/框架线索）。
- `persist_assets` 把可达站点写入资产图（HTTP **service**），并入本任务范围。

### 5. 写回与汇报

- 对任务内探索：用 `record_fact` 汇总本轮（行业、来源查询、可达数、典型技术栈分布）。
- 给用户：Markdown 表——名称 | 最终 URL | 状态 | 标题 | 技术线索 | asset_id。
- 高价值站（异常管理口、旧栈）在 fact 里点名，**不要**在本 skill 内做漏洞利用。

---

## 禁止

| 禁止 | 原因 |
|---|---|
| 未授权域名/IP 探测 | 超出任务范围 |
| 爆破后台、撞库、注入 | 本 skill 只做门户搜集与指纹 |
| 编造 URL（不经过搜索/名录证据） | 易产生误伤与垃圾资产 |
| 一次塞入上千 URL | 工具上限 200；分批 |
| 把「搜索结果标题」当「已取证漏洞」 | 仅 `report_finding` 真实触发 |

---

## 与 Cursor/TORCH 协同

若在 Cursor 侧已有合同资产清单，优先 `insert_assets` / ScopeSentry 同步，再对本任务范围内未覆盖的类补搜。

出口代理按工作台系统设置；探测走 `batch_probe_sites` 直连 GET，不替代流量 MITM 录制。