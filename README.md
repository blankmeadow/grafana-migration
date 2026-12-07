# Grafana 8.1.7 → 9.5.3 仪表盘迁移工具箱

[English quick start](README.en.md) · [MIT 许可证](LICENSE)

基于 Grafana 经典 HTTP API 的纯标准库 Python 3 迁移工具，用于从 **Grafana 8.1.7（kube-prometheus）** 安全迁移约 100–200 个内置/provisioned 与自定义仪表盘到 **Grafana 9.5.3（VictoriaMetrics Docker Compose）**。

---

## 1. 运行环境与安全边界

- **依赖要求**：仅需 Linux 与 **Python 3.8+**（纯标准库实现，零第三方依赖，无需 `pip` 或虚拟环境）。
- **只读与非破坏性原则**：
  - 对源端 Grafana 8.1.7 **仅执行只读 HTTP GET**。
  - **永不修改** Docker / Kubernetes 卷、provisioning 文件、数据源配置、告警规则、用户/团队/ACL。
  - **永不删除或覆盖**目标端任何既有仪表盘（包括 VictoriaMetrics / VictoriaLogs / vmagent 等既有或 file-backed 仪表盘）。
  - 所有写入均使用 **仅新建（create-only）** 语义：`POST /api/dashboards/db` 强制设置 `id: null`、`version: 0`、`overwrite: false`；即使目标端在并发竞态中出现同名/同 UID 面板，也会由 Grafana 返回 `412/409` 拦截而不会覆盖。
  - **默认演练（dry-run）**：不传 `--apply` 时不会发起任何远程写入。
  - **防凭证泄露**：禁用 HTTP 自动重定向（遇到 `301/302/303/307/308` 立即中止并报错），绝不向重定向目标转发 `Authorization` 头；所有备份与报告目录权限收紧为 `0700`，文件权限为 `0600`。
  - **无盲目 POST 重试**：仅对幂等只读 `GET` 执行有界指数退避重试；`POST` 遇到超时/断连时绝不盲目重试，而是通过 `GET /api/dashboards/uid/{uid}`（或目录 UID）回查确认状态，必要时可通过幂等重跑恢复。

### 明确不在本工具迁移范围内（Scope Exclusions）

以下内容需单独处理，工具不会修改或自动迁移：
- 数据源本身的创建与配置（目标端需先配置好指向 VictoriaMetrics 的 `prometheus` 类型数据源）；
- Grafana 8 旧版告警规则到 Grafana 9.5 Unified Alerting 的迁移、告警联系点与通知策略；
- Library Panels（库面板）本身的定义迁移；
- 目录/仪表盘细粒度 ACL 权限、用户、团队、收藏（Star）、组织设置、快照（Snapshots）、播放列表（Playlists）；
- 目标端缺失的第三方可视化面板插件安装；
- Prometheus / kube-prometheus 的 recording rules（预聚合规则）与采集端 label 改写规则。

---

## 2. 目录结构

```text
grafana-migration/
├── README.md                        # 本使用说明
├── grafana_migrate.py               # 核心脚本（Python 3.8+ 纯标准库：迁移 + 备份/恢复）
├── check.sh                         # 迁移只读预检包装脚本
├── migrate.sh                       # 迁移脚本（默认 dry-run；--apply 执行写入）
├── verify.sh                        # 迁移后只读校验包装脚本
├── backup.sh                        # 目标端 Grafana 9.5.3 只读快照备份脚本（仅需 TARGET_*）
├── restore.sh                       # 目标端 Grafana 9.5.3 快照恢复脚本（默认 dry-run；--apply 写入）
├── config.example.env               # 连接与策略配置模板
├── datasource-mapping.example.json  # 数据源映射模板
├── folder-mapping.example.json      # 目录映射模板
├── backup/                          # 运行时独立备份/快照目录（每次运行生成独立子目录）
└── reports/                         # 运行时独立报告目录（JSON / CSV / 摘要）
```

> 请勿将真实的 `config.env`、`datasource-mapping.json`、`folder-mapping.json` 及 `backup/`、`reports/` 下的运行时文件打包或提交到版本库。

---

## 3. 认证方式、权限要求与网络配置

### 3.1 认证方式（两端均支持 Bearer 与 Basic）

| 端 | 推荐认证方式 | 说明 |
|---|---|---|
| **源端（Grafana 8.1.7）** | `SOURCE_AUTH_TYPE=bearer`（API Key） | 在 Grafana 8.1.7 UI → Configuration → API Keys 创建 **Admin** 角色 API Key（也可用 `basic` 账号密码）。 |
| **目标端（Grafana 9.5.3）** | `TARGET_AUTH_TYPE=bearer`（Service Account Token） | **Grafana 9.5 已在 UI 中移除新建 API Key 入口**，请在 Administration → Service Accounts 创建服务账号并生成 Token（已有未过期 API Key 或 `basic` 账号密码也兼容）。 |

### 3.2 所需组织权限（Org Permissions）

- **源端（8.1.7）**：强烈建议使用 **Org Admin**。
  - Grafana 8.x 中 `GET /api/datasources` 需要 Admin 权限；Admin 还可保证 `/api/search` 看到受目录 ACL 限制的全部面板（包含 kube-prometheus 的 provisioned 面板）。本工具对源端严格只读。
- **目标端（9.5.3）**：强烈建议使用 **Org Admin**（最低需 **Org Editor** 且具备 `datasources:read`、`folders:create`、`dashboards:create`）。
  - 使用 Admin 的核心安全原因：若权限受限导致 `/api/search` 看不到某些受 ACL 保护的目标既有面板，清单可能不完整；同时注意在 Grafana 9.5.3 中，当 provisioning 配置 `allowUiUpdates: true` 时，即使是文件驱动的面板，`meta.provisioned` 也为 `false`（详见源码 `GetDashboard`），因此本工具会**无差别保护目标端全部既有 UID**。
- 多组织（Multi-Org）下若使用 Basic Auth，可设置 `SOURCE_ORG_ID` / `TARGET_ORG_ID`（通过 `X-Grafana-Org-Id` 请求头指定）；API Key 与 Service Account Token 本身已绑定所属组织，留空即可。

### 3.3 TLS 与反向代理子路径

- **TLS 校验**：默认 `SOURCE_VERIFY_TLS=true`、`TARGET_VERIFY_TLS=true`。若使用企业自签证书，请配置 `SOURCE_CA_CERT` / `TARGET_CA_CERT` 指向 CA PEM 文件，**不要随意关闭校验**。
- **反向代理子路径**：直接填写完整前缀即可（如 `https://monitor.example.com/grafana`），脚本会自动拼接 `/api/...` 而不会吞掉子路径。
- **重定向拦截**：若 URL 填错协议（如填了 `http://` 被反代 301 到 `https://`）或认证失效被 302 到 `/login`，工具会立即阻断并打印 `Location`，确保绝不向重定向地址转发凭证。

---

## 4. Linux 桌面端标准操作流程（可直接复制执行）

### 第 1 步：初始化配置与最小权限

```bash
cd /path/to/grafana-migration
chmod +x check.sh migrate.sh verify.sh backup.sh restore.sh grafana_migrate.py

cp config.example.env config.env
chmod 600 config.env

cp datasource-mapping.example.json datasource-mapping.json
cp folder-mapping.example.json folder-mapping.json
```

编辑 `config.env`，填入源端与目标端域名及凭证（Bearer Token 或 Basic 用户名/密码）。

### 第 2 步：执行只读预检（获取版本、目录、面板数与数据源清单）

```bash
./check.sh
```

查看输出与 `reports/check-<timestamp>-<id>/check-report.json`，记录：
1. 源端所有数据源的 `uid`、`name`、`type`、`isDefault`；
2. 目标端所有数据源的 `uid`、`name`、`type`、`isDefault`；
3. 两端可访问目录数、面板总数（含源端 provisioned 面板）及目录 UID 列表。

### 第 3 步：填写 `datasource-mapping.json` 与 `folder-mapping.json`

#### 3.1 `datasource-mapping.json` 配置要点

- **强烈建议目标端使用 Grafana 内置 `prometheus` 类型数据源指向 VictoriaMetrics**（VictoriaMetrics 原生兼容 PromQL HTTP API），这样可以完整保留源端 kube-prometheus 面板的 PromQL 前端查询语义、图例格式化与变量查询行为。
- 映射规则按以下优先级匹配，且会对照目标端实时 `/api/datasources` 校验 `target_uid` / `target_name` / `target_type`：
  1. `by_uid`（源数据源 UID → 目标数据源，最精确）
  2. `by_name`（源数据源 Name → 目标数据源，适配 Grafana 8 常见字符串引用）
  3. `default_source_target`（用于显式映射源端隐式默认数据源 `null`/空值/`default`，**绝不会把源端隐式默认误绑为目标端默认数据源**）
  4. `by_input`（用于替换导入模板风格的 `${DS_PROMETHEUS}` 等 `__inputs` 占位符）
  5. `by_type`（按插件类型兜底，如 `"prometheus"`）
- **保留内置与有效变量**：
  - `-- Grafana --`、`-- Mixed --`、`-- Dashboard --`、`__expr__` 以及 Grafana 8 旧版表达式 UID `-100`（字符串/对象形式，Grafana 9.5.3 `datasource_srv.ts` 均视为内置表达式）会原样保留为内置数据源，绝不误判为用户数据源；
  - 面板 `templating.list` 中已声明的 `$datasource` / `${datasource}` / `[[datasource]]` 变量引用会保留；
  - `type: "datasource"` 变量会自动校验目标端是否存在对应插件类型、验证 `regex` 是否能命中目标数据源、要求映射后的选中目标**必须满足静态 `regex`**（否则阻塞，绝不静默回退）、并将 `current.value` 与 `current.text` 均改写为目标数据源的**名称（name）**（Grafana 9.5.3 前端 `datasource/reducer.ts` 中变量选项以 `source.name` 同时作为 `value` 和 `text`，而面板/查询直接引用仍使用 `{type, uid}` 对象）；未知历史选中值也会明确阻塞并提示补充映射；
  - 嵌套折叠行（collapsed `row.panels[]`）、旧版 `rows[]`、面板内多 `targets[]`、注释 `annotations.list[]` 与模板查询变量均会递归改写，同时**完整保留所有 PromQL/查询表达式原文**。
- **跨类型保护**：默认 `options.allow_type_change: false`。若源 `prometheus` 数据源被映射到目标非 `prometheus` 类型（例如 VictoriaLogs 或专用插件），会直接阻塞并提示确认，避免静默破坏查询语义。

#### 3.2 `folder-mapping.json` 配置要点

- `default_strategy` 支持：
  - `"preserve"`（默认）：尽可能保留源目录 UID 与名称；若目标已存在同 UID 目录则复用；若目标无同 UID 但有唯一同名目录且 `auto_match_by_title: true` 则复用并给出提示；否则在 `--apply` 时仅对确有待迁面板的缺失目录执行 `POST /api/folders`。
  - `"general"`：未显式映射的非根目录统一迁入根 `General`。
  - `"block"`：未显式映射的非根目录直接阻塞。
- `mappings`（按源目录 UID）与 `by_title`（按源目录标题）支持三种模式：
  - `{"mode": "existing", "target_uid": "已有目标目录UID"}`（目标必须已存在，否则阻塞）
  - `{"mode": "create", "target_uid": "新UID", "target_title": "新标题"}`（目标不存在则创建，已存在同 UID 则幂等复用）
  - `{"mode": "general"}`（或简写 `""` / `"general"`，迁入根 `General`）

### 第 4 步：执行 Dry-Run 演练（零远程写入，生成全量备份与计划）

```bash
./migrate.sh
```

演练完成后重点检查：
- 备份目录：`backup/dryrun-<timestamp>-<id>/`
  - `source/dashboards/*.json`：源端 `GET /api/dashboards/uid/{uid}` 完整原文（含 `meta` 与 `dashboard`）
  - `target/dashboards/*.json`：目标端既有/受保护/冲突面板原文
  - `source/` & `target/` 下的 `datasources.json`、`folders.json`、`search_dashboards.json`
  - `planned/folders.json`、`planned/plan.json` 与 `planned/dashboards/*.json`（转换后待写入 JSON）
- 报告目录：`reports/dryrun-<timestamp>-<id>/`
  - `migration-report.json`（机读全量明细）
  - `migration-report.csv`（表格化逐项状态、改写数、告警/库面板计数、阻塞原因）
  - `summary.txt`（中文汇总）

如发现含旧版嵌入式告警（`panel.alert`）的面板且确认仅迁移图表、不迁旧版告警：
```bash
./migrate.sh --legacy-alerts strip
```

如仅试迁单个或少量面板（强烈推荐先灰度 1–3 个面板）：
```bash
./migrate.sh --only-uid <uid1> --only-uid <uid2>
```

### 第 5 步：正式执行迁移（必须显式传入 `--apply`）

每次 `--apply` 都会执行**全新实时盘点 + 独立完整备份 + create-only 写入**（不使用过期静态快照回放，避免 dry-run 与 apply 之间目标端状态漂移或误打到错误实例）：

```bash
./migrate.sh --apply
# 若需移除旧版 panel.alert（原文仍完整保留在本次备份目录中）：
# ./migrate.sh --apply --legacy-alerts strip
```

- 每次 `POST /api/dashboards/db` 均校验返回 `HTTP 200` + `status="success"` + 精确匹配 `uid`；若遇到 `HTTP 202`（pending）或网络超时/502/503/504 等歧义结果，工具绝不盲目重试 POST，而是回查 `GET /api/dashboards/uid/{uid}` 并比对目录、标题、查询与数据源绑定完全一致后才确认成功。
- **幂等重跑**：若中途因个别网络波动中断或修复了若干阻塞面板后再次运行 `./migrate.sh --apply`，已迁移且内容一致的面板会自动标记为 `skipped_already_migrated` 并跳过，不会重复覆盖。

### 第 6 步：自动校验（Verify）

默认自动读取最近一次 `apply-*` 运行的 `plan.json`（也可显式指定 `--run-dir` 或 `--plan`）：

```bash
./verify.sh
# 或指定某次运行：
# ./verify.sh --run-dir backup/apply-<timestamp>-<id>
```

校验逻辑（对目标端只读）：
1. **实例与 Org 绑定校验**：核对当前 `TARGET_URL` 与 `GET /api/org` 必须与 `plan.json` 记录的目标实例和组织一致，防止错检其他环境；
2. 按目标 UID 调用 `GET /api/dashboards/uid/{target_uid}`，校验所有新建面板**以及 `skipped_already_migrated` 面板**（实时检测迁移后的漂移或误删），检查是否 `missing`（404）；
3. 比对目标 `meta.folderUid`、面板 `title`、面板数量、所有查询表达式（`expr`/`rawSql`/`query`/`legendFormat`）、数据源模板变量与全部数据源绑定；
4. 对照目标端实时 `/api/datasources`，确认无残留旧名称、无残留 `${DS_...}`、无指向不存在数据源的引用；
5. 若原迁移运行中存在任何写入失败项（`failed_*` / `race_conflict_protected`），校验会将其标为 `failed_in_migration` 并返回非零退出码 `3`，不会静默返回 `0`；
6. 输出 `reports/verify-<timestamp>-<id>/` 下的 `verify-report.json`、`verify-report.csv` 与 `summary.txt`。

---

## 5. 退出码说明（Exit Codes）

| 退出码 | 含义 | 典型场景与处理建议 |
|---|---|---|
| `0` | 完全成功 | `check` 无映射错误；`migrate` 所有项均为 `planned`/`created`/`created_confirmed_after_timeout`/`skipped_already_migrated`；`verify` 全部待校验项均为 `verified_ok`。 |
| `1` | 致命错误中止 | 配置文件错误、认证/权限失败（401/403）、HTTP 重定向拦截（3xx）、TLS 证书错误、分页清单不完整、备份落盘失败、`datasource-mapping.json` 静态规则指向不存在的目标数据源。**在 `--apply` 写入前发生时不会发起任何 POST。** |
| `2` | 部分阻塞 / 存在冲突或单项失败 | 存在未映射/歧义数据源、UID/目录冲突、同目录同名冲突、计划内冲突、未放行的旧版 `panel.alert` 或 `libraryPanel`、或 `--apply` 中个别面板 POST 失败。其余合格面板已完成处理，请查看 CSV/JSON 报告逐项修复后重跑。 |
| `3` | 校验不通过 | `verify` 发现 `missing`、`mismatch` 或 `error` 项。 |
| `4` | CLI 参数或 Python 版本错误 | 参数不合法或 Python 版本低于 3.8。 |

---

## 6. 常见冲突、阻塞状态与处置方案

| 状态 | 原因 | 处置方案 |
|---|---|---|
| `skipped_already_migrated` | 目标 UID 已存在且目录、标题、查询与数据源绑定与计划完全一致 | 正常幂等跳过，无需处理。 |
| `skipped_uid_conflict` | 目标 UID 已被既有面板占用（如 VM/VL/vmagent 或人工修改过的面板），内容与计划不同 | 默认永久保护目标端不覆盖。若需保留两者，请勿覆盖既有面板，可人工从 `backup/<run_id>/source/dashboards/<uid>.json` 改 UID 后单独导入。 |
| `blocked_uid_collides_with_folder` | 目标端已有**同 UID 的目录**（Grafana 中目录与面板共用同一 org 内的 UID 命名空间） | 在 `folder-mapping.json` 或手工导出中为冲突对象更换 UID。 |
| `blocked_title_in_folder_conflict` | 目标目录内已有不同 UID 但同名（忽略大小写）的面板 | 在 `folder-mapping.json` 中将源目录映射到独立的新目录（如 `"mode": "create", "target_title": "... (Migrated)"`）。 |
| `blocked_plan_title_collision` | 多个源目录合并到同一目标目录后出现同名面板 | 拆分 `folder-mapping.json` 目标目录，避免同名面板落入同一目录。 |
| `blocked_transform`（数据源未映射/歧义/类型不匹配） | 面板/变量/注释中的旧数据源未在 `datasource-mapping.json` 中配置、存在重名歧义或类型不一致 | 根据报告中的 `reasons` 在 `datasource-mapping.json` 的 `by_uid` / `by_name` / `by_input` / `default_source_target` 补充精确映射（优先指向目标 `prometheus` 类型数据源）。 |
| `blocked_transform`（含 `panel.alert`） | 源面板包含 Grafana 8 旧版嵌入式告警 | 查看原备份中的 `panel.alert` 定义，在目标端 Unified Alerting 手工重建告警；若需先迁图表，可使用 `--legacy-alerts strip`。 |
| `blocked_transform`（含 `libraryPanel`） | 源面板引用了 Library Panel | 在目标端手工重建对应 Library Panel 并手工迁移该面板；或确认源备份中 Grafana 8 已展开完整面板模型后显式使用 `--library-panels unlink` 转为独立面板。 |
| `race_conflict_protected` | `--apply` 写入瞬间被目标端 `409/412` 拦截（并发创建了同 UID/同名面板） | 安全保护生效，未覆盖目标面板；重新执行 `./migrate.sh` 演练查看最新状态。 |
| `failed_ambiguous_post` | POST 超时且回查 `GET /api/dashboards/uid/{uid}` 未查到记录 | 未做盲目重试；确认目标端网络恢复后直接重跑 `./migrate.sh --apply` 即可幂等补齐。 |

---

## 7. 人工出图验证（Explore）、指标/标签与版本差异注意事项

接口校验（`./verify.sh`）通过仅保证**仪表盘 JSON、目录与数据源绑定正确**；实际生产切流前，请按以下步骤抽检典型仪表盘（建议覆盖节点、Pod/容器、集群总览与业务自定义面板）：

1. **在 Grafana 9.5.3 Explore 中验证核心 PromQL**：
   - 从代表性面板复制 `expr` 到 **Explore**，选择映射后的 VictoriaMetrics（`prometheus` 类型）数据源执行；
   - 核对关键时间序列是否返回数据，确认时间范围、步长（`step`）与 `$__rate_interval` / `$__interval` 行为符合预期。
2. **排查标签（Labels）与采集差异**：
   - kube-prometheus 与 VictoriaMetrics（`vmagent`）抓取配置可能存在标签命名差异，例如 `cluster`、`namespace`、`job`、`instance`、`pod`、`container` 或 `prometheus_replica`；
   - 若模板变量下拉为空，先在 Explore 执行变量对应的 `label_values(...)` 或 `query_result(...)` 检查实际标签集合。
3. **排查 Recording Rules（预聚合规则）依赖**：
   - kube-prometheus 内置面板高度依赖预聚合指标，例如：`node_namespace_pod_container:container_cpu_usage_seconds_total:sum_irate`、`namespace_cpu:kube_pod_container_resource_requests:sum`、`cluster:node_cpu:ratio_rate5m` 等；
   - 若 Explore 查无此类指标，说明目标 VictoriaMetrics / `vmalert` 尚未同步对应的 recording rules，需在 `vmalert` 侧补齐规则（与仪表盘迁移工具本身无关）。
4. **插件与面板可视化差异（8.1.7 → 9.5.3）**：
   - 旧版 `graph`（Graph old）、`singlestat`、`table-old` 等面板在 Grafana 9.5.3 中大多仍可加载或自动提示迁移至 `timeseries`/`stat`/`table`，但部分第三方插件（如 `grafana-piechart-panel` 旧版、特定状态面板插件）需提前在目标 Grafana Docker Compose 中通过 `GF_INSTALL_PLUGINS` 安装，否则前端会显示 `Panel plugin not found`。
   - Grafana 8 嵌入式旧版告警（`panel.alert`）不会自动转换为 Grafana 9.5 Unified Alerting 规则；使用 `--legacy-alerts strip` 剥离后，请依据 `backup/<run_id>/source/dashboards/*.json` 中的原始定义在目标端或 `vmalert` 重建告警。

---

## 8. 迁移后 Grafana 9.5.3 备份与恢复（`backup.sh` / `restore.sh`）

迁移完成后，可复用同一套工具对目标端 **Grafana 9.5.3** 做日常只读快照备份与缺失面板/目录恢复。该流程**仅需配置 `config.env` 中的 `TARGET_*`**（无需配置 `SOURCE_*` 或映射文件）。

### 8.1 保守适用边界

- **只做仪表盘与目录级恢复**：通过 HTTP API 备份全部仪表盘原文（含 `meta` 与 provisioned 面板）、目录清单、以及去敏数据源元数据清单（仅 UID/name/type/isDefault 等安全元数据，**不含数据源 URL/endpoint 或任何密钥**）。
- **绝不覆盖或删除**：`restore.sh` 默认 `dry-run`；`--apply` 时仅对**目标端缺失的自定义仪表盘与缺失目录**执行 create-only POST（`id=null, version=0, overwrite=false`），完整保留所有既有面板、目录、数据源与 provisioning 状态。
- **跳过 file-provisioned 面板的 API 恢复**：包含 `meta.provisioned=true` 或 `meta.provisionedExternalId` 非空（即使 `allowUiUpdates=true`）的面板，恢复时会自动标记 `skipped_provisioned`——此类面板应通过宿主机/容器挂载的 provisioning 目录恢复原 JSON 文件。
- **跳过不安全引用**：含旧版 `panel.alert` 或 `libraryPanel` 引用的面板会被明确阻塞（不修改告警规则，也不静默依赖未确认的库面板）；恢复前会校验全部数据源 UID/name/type（含旧字符串引用与数据源变量），**同实例恢复保持原始数据源绑定不做重映射**。
- **同实例 URL/Org 绑定**：`restore.sh` 强制校验当前 `TARGET_URL` 与 `Org ID` 与快照一致（适用于原实例误删恢复或同域名/同 Org 重建后的恢复）；若需跨新域名/新实例迁移并重映射数据源，请使用 `migrate.sh`（或先配置同域名访问别名）。
- **完整实例级灾备说明**：本工具**不替代** Grafana 全实例备份。整机/数据库/配置文件/插件/告警与 VictoriaMetrics 指标存储的完整灾备，请遵循 Grafana 官方备份文档（[Back up Grafana](https://grafana.com/docs/grafana/latest/administration/back-up-grafana/)）并独立备份 VictoriaMetrics 数据卷。

### 8.2 备份与恢复操作命令

```bash
# 1. 只读快照备份目标端 Grafana 9.5.3（生成独立目录 backup/snapshot-<timestamp>-<id>/）
./backup.sh

# 2. 恢复演练（默认 dry-run，零远程写入；校验快照完整性、目标实例身份与数据源存在性）
./restore.sh --from-backup backup/snapshot-<timestamp>-<id>

# 3. 正式恢复缺失的自定义仪表盘与目录（仅 create-only，不覆盖既有面板）
./restore.sh --from-backup backup/snapshot-<timestamp>-<id> --apply

# 可选：仅恢复指定 UID 的面板
./restore.sh --from-backup backup/snapshot-<timestamp>-<id> --only-uid <uid1> --apply
```

- **快照完整性保护**：若备份过程中任意面板读取失败、404 消失、UID 变化或目标版本/Org 发生变化，清单中 `restorable` 会标记为 `false` 并返回退出码 `1`，`restore.sh` 会直接拒绝不完整快照。
- **输出路径**：快照保存在 `backup/snapshot-<timestamp>-<id>/`（含 `snapshot-manifest.json`、相对路径 `dashboards/*.json`、`folders.json`、`datasources.json`，目录 `0700`/文件 `0600`）；报告保存在 `reports/backup-*` 与 `reports/restore-*`。

### 8.3 澄清：VictoriaMetrics Docker Compose 中的 Provisioning 目录与 JSON 文件

在典型的 VictoriaMetrics Docker Compose 部署（参见官方示例 [compose-vm-single.yml](https://github.com/VictoriaMetrics/VictoriaMetrics/blob/master/deployment/docker/compose-vm-single.yml)）中：

- `provisioning/dashboards/`：通常存放 **dashboard provider YAML**，其中 `options.path` 指向挂载的仪表盘 JSON 目录；
- `provisioning/datasources/`：存放 **datasource provisioning YAML**（定义 VictoriaMetrics / VictoriaLogs 等数据源）；
- `vm.json` / `vmagent.json` / VictoriaLogs 等 JSON 文件：**仅描述 Grafana 监控视图（仪表盘定义），并不存储任何时序指标或日志数据**（监控数据存储在 VictoriaMetrics / VictoriaLogs 各自的数据卷中）；
- 若开启了 `allowUiUpdates: true`，直接覆盖更新宿主机挂载的 JSON 文件可能会覆盖此前在 UI 中对该 provisioned 面板做的修改；不同 Compose 版本中具体目录名与挂载文件名可能略有差异，请以本机 `docker-compose.yml` 为准。

---

## 9. 官方与版本参考资料

- **Grafana 8.1.7 HTTP API（Dashboard / Folder / Search / Data Sources）**：
  - `GET /api/health`、`GET /api/datasources`、`GET /api/search?type=dash-db|dash-folder&limit=...&page=...`、`GET /api/dashboards/uid/:uid`
  - 参考：Grafana v8.1 HTTP API 文档（`https://grafana.com/docs/grafana/v8.1/http_api/`）与 Grafana 8.1.7 服务端处理器实现（`pkg/api/dashboard.go`、`pkg/api/search.go`）
- **Grafana 9.5.3 HTTP API、Service Accounts 与前端变量行为**：
  - `POST /api/folders`、`POST /api/dashboards/db`（支持 `folderUid`、`id: null`、`version: 0`、`overwrite: false`）
  - Grafana 9.5 移除 API Key 新建入口，迁移至 Service Accounts：`https://grafana.com/docs/grafana/v9.5/administration/service-accounts/`
  - Grafana v9.5 HTTP API 文档：`https://grafana.com/docs/grafana/v9.5/developers/http_api/`（Dashboard / Folder / Search / Data source / Library Element API）
  - 9.5.3 Provisioning 与前端实现验证：`meta.provisioned` 在 `allowUiUpdates: true` 时为 `false`（即便存在 `meta.provisionedExternalId`）；数据源变量选项在 `public/app/features/variables/datasource/reducer.ts` 中以 `source.name` 同时作为 `value` 与 `text`；表达式数据源兼容 `__expr__` 与旧版 `-100`（`public/app/features/plugins/datasource_srv.ts`）。
- **Grafana 官方备份与 Provisioning 文档**：
  - 官方备份指南：`https://grafana.com/docs/grafana/latest/administration/back-up-grafana/`
  - 官方 Provisioning 文档：`https://grafana.com/docs/grafana/v9.5/administration/provisioning/`
- **VictoriaMetrics 与 Grafana 集成**：
  - VictoriaMetrics 官方 Grafana 集成文档：`https://docs.victoriametrics.com/victoriametrics/integrations/grafana/`（PromQL 兼容接口，支持 Grafana 原生 `prometheus` 数据源）
  - VictoriaMetrics 官方 Docker Compose 示例：`https://github.com/VictoriaMetrics/VictoriaMetrics/blob/master/deployment/docker/compose-vm-single.yml`

## 许可证

本项目使用 [MIT 许可证](LICENSE)。
