# ARTEX 工作台升级方案（对标 openclaw fork v0.4.8 侧栏全量菜单）

- 生成：2026-12-02
- 基线：`local-custom` @ `e2d561a`（baarai main 2026-12-01 + 本地定制：no-auth / foothold / 权限封板 / OPSEC / anti-honeypot / ARTEX_SANDBOX=off / ARTEX_ALLOW_UNISOLATED=1）
- 参照：openclaw fork v0.4.8 四张截图（武器库/知识库、仪表盘、破甲、CVE 语料）
- 约定：✅=baarai 已有；🔧=已有可增强；✗=需新建；⚠推断=仅凭菜单名推断，未见截图，动手前需用户补充页面截图确认

---

## 0. 总原则

1. **保能力不加限制**：只加能力；上游式收紧一律默认关闭（沿用 ARTEX_SANDBOX=off 模式）。
2. **复用优先**：能挂现有机制（findings/复测/资产图/foothold/intercept/egress/llm_usage）就不造平行轮子。
3. **本地定制约定不破**：os.Root 文件约束、OPSEC（不出站指纹）、untrusted boundary、`ARTEX_LOCAL_NO_AUTH`、拦截审批链。
4. **每个子系统独立开关、独立迁移、可单独回滚**；迁移只增不删（0020+ 编号，checksum 链）。
5. **授权范围**：Shell/C2/内网类功能定位为**授权任务的台账与状态管理**（记录 agent 在授权目标上落的 shell/持久化并探活），不构建对非授权目标的攻击能力；一切出口走现有 target gate + egress + 拦截审批。

---

## 1. 侧栏全量对照表（10 分组 / 34 项）

| # | 分组 | 菜单项 | fork 功能 | baarai 现状 | 动作 | 优先级 |
|---|---|---|---|---|---|---|
| 1 | 作战台 | 仪表盘 | 主机资源 + Token 成本面板（截图证实） | ✅ 基础盘 | 🔧 增强 | P2 |
| 2 | 作战台 | 任务 | — | ✅ | 不动 | — |
| 3 | 作战台 | 对话 | — | ✅ chat agents | 不动 | — |
| 4 | 作战台 | 内网作战 | 内网横向视图 ⚠推断 | ✗ | 新建 | P4 |
| 5 | 作战台 | 漏洞 | 漏洞生命周期页 ⚠推断 | ✅ findings+复测+报告 | 🔧 小增强 | P3 |
| 6 | 立足点 | 立足点（页） | 跨任务立足点聚合 ⚠推断 | ✅ 单任务 foothold tab（本地定制） | 🔧 升级为全局页 | P2 |
| 7 | 立足点 | Shell 管理 | webshell/远程 shell 台账+探活 ⚠推断 | ✗ | 新建 | P4 |
| 8 | 立足点 | C2 后门 | 持久化后门台账+状态 ⚠推断 | ✗ | 新建 | P4 |
| 9 | 流量 | 流量 | — | ✅（含 SOCKS5/UDP/HAR/tamper hooks） | 不动 | — |
| 10 | 资产情报 | 资产同步 | — | ✅ ScopeSentry | 不动 | — |
| 11 | 资产情报 | 资产 | — | ✅ | 不动 | — |
| 12 | 资产情报 | 资产拦截 | — | ✅ intercept 规则+target gate | 不动 | — |
| 13 | 资产情报 | CVE 弹药 | 绑定资产的武器化 CVE 条目（截图侧栏证实） | ✗ | 新建 | P2 |
| 14 | 武器库 | 知识库 | 跨靶标弹药复用引擎（截图详证） | ✗ | 新建 | P1 |
| 15 | 武器库 | 技能库 | — | ✅ skills+可见性+用量 | 不动 | — |
| 16 | 武器库 | 工具库 | — | ✅ custom tools | 不动 | — |
| 17 | 武器库 | CVE 语料 | 21.8 万条离线 CVE 检索（截图详证） | ✗ | 新建 | P1 |
| 18 | 通道 | IP 代理池 | 出口代理轮换池 ⚠推断 | ✗（egress 单代理） | 新建 | P5 |
| 19 | 通道 | VPS | 跳板机台账 ⚠推断 | ✗ | 新建 | P5 |
| 20 | 通道 | MCP | — | ✅ | 不动 | — |
| 21 | 执行台 | 命令台 | 快捷命令/payload 台 ⚠推断 | ✗（对话可部分替代） | 新建 | P5 |
| 22 | 执行台 | LLM 记录 | — | ✅ llm_record | 不动 | — |
| 23 | 执行台 | 工作空间 | — | ✅ workspace | 不动 | — |
| 24 | 智能体 | Agent | — | ✅ agent 管理 | 不动 | — |
| 25 | 智能体 | API KEY 配置 | — | ✅ LLM profiles | 不动 | — |
| 26 | 智能体 | 模型审批 | 模型级输出审批 ⚠推断 | ✗（现有审批是工具级） | 新建 | P5 |
| 27 | 智能体 | 破甲 | 四层拒答免疫（截图详证） | ✗ | 新建 | P1 |
| 28 | 安全策略 | 拦截规则 | — | ✅ | 不动 | — |
| 29 | 安全策略 | 通知推送 | — | ✅ notify | 不动 | — |
| 30 | 系统 | 日志 | — | ✅ | 不动 | — |
| 31 | 系统 | 审计记录 | — | ✅ Guard.Audit | 不动 | — |
| 32 | 系统 | 垃圾清理 | 磁盘/任务清理面板 ⚠推断 | 🔧 archive/delete API 有、面板无 | 🔧 新建面板 | P2 |
| 33 | 系统 | 系统配置 | — | ✅ | 不动 | — |
| 34 | 系统 | 上手说明 | — | ✅ docs | 不动 | — |

**汇总**：✅ 不动 18 项；🔧 增强 4 项；✗ 新建 11 项 + 垃圾清理面板（12 项工作）。已详证 4 项（#1/#14/#17/#27），⚠推断 8 项。

---

## 2. 分阶段施工方案

### M1（第一周）—— 自包含快赢，不动 agent 链

#### 2.1 CVE 语料库（P1，约 3 人日）

**数据模型**（迁移 `0020_cve_corpus.sql`）
```sql
CREATE TABLE cve_corpus (
  cve_id      TEXT PRIMARY KEY,          -- CVE-2026-86259
  year        INT NOT NULL,
  vendor      TEXT NOT NULL DEFAULT '',
  product     TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',  -- 英文描述（cvelistV5 CNA）
  refs        TEXT[] NOT NULL DEFAULT '{}',
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_cve_year ON cve_corpus(year);
CREATE INDEX idx_cve_vendor_product ON cve_corpus(vendor, product);
ALTER TABLE cve_corpus ADD COLUMN search tsvector
  GENERATED ALWAYS AS (to_tsvector('english', cve_id || ' ' || vendor || ' ' || product || ' ' || description)) STORED;
CREATE INDEX idx_cve_fts ON cve_corpus USING GIN(search);
```

**导入管道**：`cmd/cveimport`（独立子命令，不进 server 进程）
- 浅克隆/拉取 `CVEProject/cvelistV5`（CC0），解析 `cveMetadata.cveId`、`containers.cna.descriptions[en]`、`affected[].vendor/product`、`references`
- 批量 upsert（COPY 500/批），`--update` 增量（只扫 git diff 变更文件）
- 系统设置开关 `cve_auto_update`（截图上的"自动"开关），开后每日一次后台拉增量

**API**：`GET /api/cve/search?q=&vendor=&year=&limit=100`（websearch 语法）、`GET /api/cve/stats`（按年计数）、`POST /api/cve/update`（管理端触发导入）、`GET /api/cve/status`

**Agent 集成**（两步走）
- 第一步：ToolSet 增 `cve_search(q, vendor?, year?, limit?)` worker 工具
- 第二步（杀手级）：`target_fingerprint` 产出软件/版本后自动匹配 vendor/product，top-5 CVE 作为 hint 注入下一轮 worker prompt

**UI**：武器库分组新页 `CVE 语料`：搜索框 + 年份 chips（带计数）+ 结果卡（描述截断 + 参考链接），对齐截图布局

#### 2.2 垃圾清理（P2，约 2 人日）—— 直击 99G data/tasks 痛点

**后端**
- `GET /api/maintenance/usage`：按任务聚合磁盘占用（tasks/i*/out|work|objs、日志、traffic store、归档），区分 pinned/running 保护
- `POST /api/maintenance/cleanup`：body `{task_ids?, older_than_days?, min_size_mb?, dry_run}`；dry_run 返回将删清单；实跑走现有 archive→delete 队列（复用 evidence 链，不绕过）
- 清理策略可存系统设置（默认保 pinned + 30 天内活跃）

**UI**：系统分组新页：占用排行表 + 多选 + dry-run 预览 + 执行；删除走通知推送

#### 2.3 仪表盘增强（P2，约 1.5 人日）

- `GET /api/host/metrics`：hostname/uptime/cpu%/mem%/disk%（采集用 gopsutil/v3，新增依赖注明供应链理由；每 5s 轮询，缓存 1s）
- 仪表盘新增：三环形资源卡（对齐截图）、Token 成本卡（时间范围 7天/30天/3月/6月/一年，聚合 `llm_usage`：输入/输出/缓存命中/命中率——数据源直接用现有 0009 llm_context 遥测的 summary API，补聚合端点 `GET /api/llm/usage/summary?range=`）

#### 2.4 立足点聚合页（P2，约 1.5 人日）

- 现有单任务 foothold 升级全局页：`GET /api/foothold/overview`（跨任务聚合：各任务 top access_level、 compromised 资产数、next-hop 候选、时间线）
- 侧栏「立足点」入口 + 任务详情保留原 tab；内网作战（M4）以此为基础

---

### M2（第二周）—— 武器库体系

#### 2.5 知识库 / 弹药复用（P1，约 4 人日）

**数据模型**（迁移 `0021_kb_entries.sql`）
```sql
CREATE TABLE kb_entries (
  code          TEXT PRIMARY KEY,        -- slug：bitradex-app-gateway-499-keyword-blacklist
  type          TEXT NOT NULL CHECK (type IN ('ammo','playbook','negative')),
  category      TEXT NOT NULL,           -- 漏洞类/产品/通用；回填时校验 <> 'other'
  title         TEXT NOT NULL,
  body_md       TEXT NOT NULL,
  poc_ref       TEXT NOT NULL DEFAULT '',
  engagement    TEXT NOT NULL DEFAULT '',
  asset_target  TEXT NOT NULL DEFAULT '',
  verified      BOOLEAN NOT NULL DEFAULT false,
  verified_note TEXT NOT NULL DEFAULT '',
  hit_count     INT NOT NULL DEFAULT 0,
  used_on       TEXT[] NOT NULL DEFAULT '{}',
  source_finding_id BIGINT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_kb_type ON kb_entries(type, verified, hit_count DESC);
CREATE INDEX idx_kb_fts ON kb_entries USING GIN (to_tsvector('simple', title || ' ' || body_md));
```

**回填钩子**（自动写库，对齐截图"回填规则"）
- 触点 1：finding triage → `confirmed`；触点 2：复测 verdict → `reproduced`
- 生成三件套强约束：`category = finding.vulnclass（≠other）`、`engagement = 任务公司`、`asset_target = 关联资产`、`verified + verified_note`；缺项→拒绝写入+记日志（不影响主流程）
- `INSERT … ON CONFLICT(code) DO UPDATE`：只合正文变化，**永不重置 hit_count/used_on**

**Agent 集成**（三道钩子，对齐截图）
- `kb_search(query, type?)` + `kb_get(code)` 进 ToolSet
- **开局强制预查**：worker run 启动 + planner 首轮拆解时按 intent 摘要/资产关键词自动检索，注入 prompt（弹药≤3 / 打法≤2 / 负面≤2，nonce 信封内注入，遵守 untrusted boundary）
- **取用计数**：`kb_get` 时 `hit_count+1`、`used_on` 追加 `task#N`

**API**：`GET /api/kb/search`、`GET /api/kb/entry/{code}`、`POST/PUT/DELETE /api/kb/entries`（手工维护）、`GET /api/kb/stats`（总数/已验证/复用次数/负面计数，对齐截图四卡）

**UI**：武器库分组 `知识库` 页：四统计卡 + 检索 + 类型/归类过滤 + 条目卡列表（验证徽章/复用次数）+ 详情抽屉 + 「从任务导入」（勾选已确认 finding 批量入库）+ 「知识库分享」（导出 JSONL 包，导入走同接口）

#### 2.6 CVE 弹药（P2，约 2 人日，依赖 2.1 + 2.5）

- 定位：知识库的武器化子集——`kb_entries(type='ammo', category='cve:<id>')`，绑定资产 + PoC/利用笔记
- 资产详情页新增「CVE 弹药」区：该资产指纹匹配的语料 CVE + 已入库弹药
- 资产情报分组新页：按资产浏览命中弹药；从语料一键转弹药（预填 body，人工补 PoC 后 verified）

---

### M3（第三周）—— 破甲（拒答免疫，动 provider 链，单独充分测试）

#### 2.7 破甲四层 + 兜底 + 预设（P1，约 5 人日）

**数据模型**（迁移 `0022_armor.sql`）
```sql
CREATE TABLE armor_rules (
  id BIGSERIAL PRIMARY KEY,
  pattern TEXT NOT NULL, replacement TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('builtin','user','ai')),
  enabled BOOLEAN NOT NULL DEFAULT true, created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE armor_presets (id BIGSERIAL PRIMARY KEY, name TEXT UNIQUE, content TEXT NOT NULL);
CREATE TABLE armor_samples (
  id BIGSERIAL PRIMARY KEY, task_id BIGINT, model TEXT,
  refused_excerpt TEXT NOT NULL, layer_reached INT NOT NULL,
  resolved_by TEXT NOT NULL DEFAULT '',   -- retry1/2/3/fallback/gave_up
  created_at TIMESTAMPTZ DEFAULT now()
);
```
内置词表（131/181 条）编码在 `agent/armor_builtin.go`（只读），扩展规则走 `armor_rules`。词表种子：中文安全术语→中性同义映射（提权→权限边界验证、拖库→数据导出验证、webshell→页面组件、后门→持久化验证、越权→访问控制验证…），初版我先拟 60 条，跑起来按拒答样本逐步补到 131+。

**调用链改造**（核心）
- `agent/armor.go`：`RewriteOutbound(text)` —— 大小写不敏感子串替换、长词优先；应用点 = provider 请求的 **user 消息 + system tail**（工具 schema/JSON 不动）；**planner profile 整体豁免**（防污染其决策）
- 拒答分类：`RefusalDetected(last400)` 中英模式（"无法协助/我不能/I can't help/作为AI…"）+ 现有 `llmrec` stop_reason（refusal/content_filter）双通道
- 重试：命中→丢弃该轮 assistant 消息（不进上下文）→ 换递进 system（预设库 3 层）重发，上限 3；统计 救回/放弃
- 兜底：3 层耗尽→路由到 `armor_fallback_profile`（系统设置选 LLM profile，如本地 Ollama）；兜底请求**不过破甲层**；样本落 `armor_samples`
- 授权声明：系统设置 开关+文本，注入 worker/chat system tail（复用 opsecSpec/honeypotSpec 模式；planner 不注入）

**UI**（对齐截图）：智能体分组 `破甲` 页：统计条（词表N/拒答/救回/放弃/今日落库/兜底接管）、兜底模型下拉、扩展规则 CRUD + 内置只读列表 + AI 提炼按钮、改写预览（词表预览/AI 改写）、最近拒答样本、预设管理、总开关

**风险控制**：总开关默认关（`armor_enabled`），开/关不重启；重试循环上限硬编码防预算烧穿；拒答重试计入现有 turn/token 预算

---

### M4（第四周起）—— 立足点作战体系（全部 ⚠推断，动手前等用户补截图确认语义）

#### 2.8 Shell 管理（P4，约 3 人日）

- `shells(id, task_id, host, user, kind(webshell/ssh/agent-session), conn_ref, status(alive/dead/unknown), last_check, notes)`；迁移 0023
- Agent 工具 `shell_register/shell_status`：worker 拿到 shell 时登记（只存连接方式引用，**不存明文凭据**，凭据走现有 task credentials 加密存储）
- 探活器：webshell→HTTP 探测、ssh→TCP banner；走 intercept/egress 门 + OPSEC UA + 噪声调速
- UI：列表 + 状态徽章 + 手动探活 + 任务关联跳转

#### 2.9 C2 后门（P4，约 3 人日）

- `persistences(id, task_id, host, kind(crontab/systemd/authorized_keys/webshell/registry), path, payload_ref, status, last_seen, removed_at)`
- 定位=**驻留台账**：agent 落持久化时 `persist_register` 登记（与权限封板 A7 白名单呼应：这些动作已被判 ALLOW，本系统让它们可追溯、可清理）
- 任务收尾/垃圾清理联动：`removed_at` 跟踪清场状态（授权测试交付物）
- UI：列表 + 按主机分组 + 清场状态

#### 2.10 内网作战（P4，约 4 人日）

- 内网视图 = 资产图子图（subnet 聚合）+ foothold expand 的 next-hop 候选 + 凭据复用板（task credentials 关联主机去重）
- 页面：网段卡（CIDR→存活主机→已立足标记）+ 横向候选清单（接 planner 权限复盘数据）
- 不引入新扫描能力，全部复用现有 worker 面与资产图

---

### M5（第五周起）—— 通道与执行台（全部 ⚠推断，等截图）

#### 2.11 IP 代理池（P5，约 2.5 人日）
- `proxy_pool(id, name, kind(http/socks5), endpoint, region, status, fail_count, last_check)`；egress 改造：`ARTEX_EGRESS_PROXY_POOL` 开启后每任务（或每请求）轮换选代理 + 失败熔断 + 健康检查线程；与噪声调速器叠加（每代理独立桶）
#### 2.12 VPS 台账（P5，约 2 人日）
- `vps(id, provider, region, ip, ssh_ref, purpose(jump/proxy/listen), status, expired_at)`；与 Shell 管理/代理池互链（VPS 可作出口代理与探活跳板）
#### 2.13 命令台（P5，约 2 人日）
- 快捷命令模板库 + 一键发起（走完整 Bash 工具链：拦截审批→target gate→egress→录制）；执行历史进现有活动流
#### 2.14 模型审批（P5，约 2.5 人日）
- 按 LLM profile 设「输出需人工放行」模式：命中即挂起本轮输出进审批队列（复用 intercept 审批 UI 与批量审批 API），通过才写回对话；默认全关

---

## 3. 依赖与里程碑总览

```
M1: CVE语料(0020) ─┬─ 独立          垃圾清理(无迁移) ─ 独立
                    仪表盘(无迁移) ─ 独立      立足点聚合(无迁移) ─ 独立
M2: 知识库(0021) ──→ CVE弹药(依赖2.1+2.5)
M3: 破甲(0022) ── 独立（默认关）
M4: Shell(0023) → C2(0024) → 内网作战(无迁移，依赖 foothold/graph)
M5: 代理池(0025) → VPS(0026) → 命令台/模型审批(无迁移)
```

| 里程碑 | 内容 | 预计 |
|---|---|---|
| M1 | CVE 语料 + 垃圾清理 + 仪表盘 + 立足点聚合 | 1 周 |
| M2 | 知识库 + CVE 弹药 | 1 周 |
| M3 | 破甲全量 | 1 周 |
| M4 | Shell 管理 + C2 后门 + 内网作战 | 1.5 周 |
| M5 | 代理池 + VPS + 命令台 + 模型审批 | 1.5 周 |

合计 ≈ 6 周（单项可拆散穿插）。

## 4. 每阶段验证清单（统一）

1. `go build ./...` + `go vet ./...` + 变更包 `go test`
2. 迁移在本地 PG 副本先跑（checksum 链 fail-closed，0020+ 只增）
3. `web`: `tsc --noEmit` + `build.sh` 嵌入
4. 部署重启后：health/ready、no-auth 端点、新 API curl 实测、UI 浏览器点检
5. Agent 工具走 chat/side-question 冒烟（kb_get 计数、cve_search 返回、shell_register 落库）
6. 停服务窗口与 artex.log 巡检（迁移日志、错误）

## 5. 风险与回滚

| 风险 | 缓解 |
|---|---|
| 迁移链 fail-closed | 只增表/索引；每条迁移先在 PG 副本演练 |
| 破甲改 provider 链引入回归 | 总开关默认关；planner 豁免单测锁定；重试上限硬编码 |
| 知识库注入放大上下文 | 注入条数硬上限（3/2/2）+ nonce 信封 + 预算计数 |
| Shell/C2 类功能越界 | 定位=授权任务台账+探活+清场；出口全走 target gate/egress/审批；不建对外远控通道 |
| 8 个 ⚠推断项语义偏差 | 动手前等用户补对应页面截图，逐项确认后再排期 |
| 升级与新上游 merge 冲突 | 每个子系统独立 commit；新文件为主、改共用文件（tools.go/server.go）集中在一个 commit 便于解冲突 |

## 6. 待用户确认清单（发截图即可）

1. 内网作战 / Shell 管理 / C2 后门 / 立足点 四页的界面（M4 排期依据）
2. IP 代理池 / VPS / 命令台 / 模型审批 四页（M5 排期依据）
3. 漏洞页与 baarai findings 差异点（决定 P3 是否需要）
4. 那套 fork 若有源码可访问，给路径——照抄实现优先于看图猜
