# ARTEX 二开改造清单（Change List）— 最终版

> 基线：`BaaRai/ARTEX` main @ `00708a2`（v0.7.2 之后）
> 分支：`feat/cn-redteam-pack`　更新：2026-12-16
> 状态：全部完成（P6 的最终文档除外）

## 0. 总览

| # | 模块 | 改了什么 | 文件 | 类型 | 状态 |
|---|---|---|---|---|---|
| 1 | 文档 | 二开方案 v0.2 | `docs/CN-REDTEAM-PACK.md` | 新增 | ✅ |
| 2 | 文档 | 二开生态调研 | `docs/FORK-RESEARCH.md` | 新增 | ✅ |
| 3 | 文档 | 用法指南「如何发挥最大作用」 | `docs/USAGE-GUIDE.md` | 新增 | ✅ |
| 4 | 技能 | suo5 隧道 | `skills/suo5-tunnel/SKILL.md` | 新增 | ✅ |
| 5 | P1 | FOFA 资产同步后端 | `server/sync_fofa.go` | 新增 | ✅ |
| 6 | P1 | 注册 4 条 FOFA 路由 | `server/server.go` | 改 | ✅ |
| 7 | P1 | 前端「资产同步」FOFA 区块 | `web/src/app/(main)/function/sync/page.tsx` | 改 | ✅ |
| 8 | P1 | 前端 API 客户端 fofa 方法 | `web/src/lib/api.ts` | 改 | ✅ |
| 9 | P2 | 中文 SRC 报告生成器 | `report/src_report.go` | 新增 | ✅ |
| 10 | P2 | 导出格式 `src-md` | `server/server.go` | 改 | ✅ |
| 11 | P2 | 单测 | `report/src_report_test.go` | 新增 | ✅ |
| 12 | P3 | src-dig 技能（知识库 49 篇 + 规则 7 篇） | `skills/src-dig/` | 新增 | ✅ |
| 13 | P3 | webshell / credential-attack / cn-recon | `skills/{webshell,credential-attack,cn-recon}/SKILL.md` | 新增 | ✅ |
| 14 | P3 | iot-protocols / mqtt-iov（自 ARTEX-God 复制） | `skills/{iot-protocols,mqtt-iov}/` | 新增 | ✅ |
| 15 | P4 | DSH 互通脚本 | `scripts/dsh_sync.py` | 新增 | ✅ |
| 16 | P5 | 本机部署验证 | 见 §4 | — | ✅（见说明） |

## 1. 具体改了什么

### 1.1 `server/sync_fofa.go`（新增，~460 行）
从 ARTEX-God 的 `server/sync_fofa.go` 移植到 0.7.2 接口：
- 四个 handler：`syncFofaStatus` / `syncFofaDatasource` / `syncFofaQuery` / `syncFofaRun`
- `fofaCreds` / `fofaClient`（走 `GlobalProxy`）/ `fofaGet` / `fofaSearch` / `fofaProbe` / `fofaIngest` /
  `splitFofaHost` / `buildFofaURL` / `rowToFofaRow`
- 凭证存 settings 表 `fofa.email` / `fofa.key`；key 掩码（`notify.IsMasked`）不会明文回显
- 字段 `host,ip,port,protocol,domain,title,server,icp`；预览上限 100；单次导入上限 5000；页大小 100
- 去掉了 God 版的「合集」概念（0.7.2 没有 `UpsertCollection`）

### 1.2 `server/server.go`（改，+7 行）
- 注册路由（在 scopesentry 路由之后）：
  - `GET  /api/sync/fofa/status`
  - `POST /api/sync/fofa/datasource`
  - `POST /api/sync/fofa/query`
  - `POST /api/sync/fofa/sync`
- 导出格式 switch 增加 `case "src-md"` → 调 `report.SRCReport(fs, now)`，文件名 `src-report-<stamp>.md`

### 1.3 `web/.../function/sync/page.tsx`（改，+221 行）
- `Tabs` 增加 `FOFA` 标签页 + `<FofaPanel />`
- `FofaPanel`：保存 email/key、状态徽章（Configured/Ready）、FOFA 语法搜索、预览表（host/ip/port/protocol/title）、
  一键导入、导入结果与报错展示。

### 1.4 `web/src/lib/api.ts`（改，+20 行）
- `fofaStatus` / `fofaDatasource` / `fofaQuery` / `fofaSync` 四个方法，对应上面四条路由。

### 1.5 `report/src_report.go`（新增）
- `SRCReport(fs []*db.DBFinding, generatedAt time.Time) string`：中文 SRC 提交报告
- 每条：标题 / 危害等级（严重/高危/中危/低危）/ 漏洞类型 / 受影响地址（来自流量绑定的 URL）/
  漏洞描述 / 复现步骤（`f.Report`）/ 证据码块 / 原始请求与响应（`ReqHead`/`RespHead`）/ 影响与修复建议占位
- 顶部加了一行提交前确认提示（范围、可复现、去重、脱敏）
- 辅助：`srcSeverityCN`、`srcAssetURLs`

### 1.6 `report/src_report_test.go`（新增）
- 单测 `TestSRCReportRendersChineseFieldsAndTraffic`：渲染中文标题、危害等级、受影响地址、原始请求。
  `go test ./report/` 通过。

### 1.7 技能包（新增）
- `skills/src-dig/`：从 clown 包的 `zcode-skill/src-dig` 移植
  - `SKILL.md`（新写的 ARTEX 适配版，68 行，引用相对路径）
  - `references/知识库/` 49 篇（未改内容）
  - `references/rules/` 7 篇（dig-scope-workflow、hunt-iter、src-value-hunting、vuln-report-format、
    researcher-blackbox-whitebox、skill-as-boost、cors-vuln-report-priority）
  - 改动：三条规则里 Grok 桌面路径 `Desktop\{任务}_SRC挖洞\...` 改为 `/workspace/...`；
    未引入 `anti-over-moralization.md` / `security-research-context.md` 两份；
    **未导入** 历史 CSV、`1.txt`、`给朋友的提示词.txt`、`.env`、`config.toml`
- `skills/webshell/SKILL.md`（36 行）：冰蝎/哥斯拉马上传、客户端实测验证、登记、交接 suo5
- `skills/credential-attack/SKILL.md`（55 行）：在线弱口令（hydra）、离线哈希（hashcat/john）、凭据复用
- `skills/cn-recon/SKILL.md`（44 行）：FOFA（对接本次二开的 `/api/sync/fofa/*`）、ICP、小程序、种子队列
- `skills/iot-protocols/SKILL.md`、`skills/mqtt-iov/SKILL.md`：自 ARTEX-God 原样复制（纯文本）
- 所有 SKILL.md frontmatter（name/description）已校验可解析

### 1.8 `scripts/dsh_sync.py`（新增）
- 用 ARTEX API 登录（`POST /api/auth/login`，Bearer JWT）
- 拉 `GET /api/exploration/findings/export?scope=all&format=json`（元数据）
- 拉 `format=md-zip` 并从中取 `evidence/<finding_id>/<binding_id>/request.http|response.http`
- 输出：`dsh_vuln_payloads.json`（字段对齐 DSH `redteam_vuln_add`：title/severity/status/evidence/
  target/request/response/method/found_by_agent/artex_id）、`src_report.md`、`summary.json`
- 标准库实现，`python3 -m py_compile` 通过

## 2. 验证结果（全部在本机实际跑过）

| 项 | 结果 |
|---|---|
| `go build ./server/` | ✅ 0 |
| `go build ./report/ ./server/` | ✅ 0 |
| `go test ./report/`（含新 SRCReport 测试） | ✅ |
| `python3 -m py_compile scripts/dsh_sync.py` | ✅ |
| 前端 `npm ci --ignore-scripts` | ✅（需 `--include=dev`，本机 npm config `omit=dev`） |
| 前端 `npx next build --webpack`（NEXT_EXPORT=1） | ✅ 产出 `web/out` 11MB |
| 本机起 PostgreSQL + `cmd/artex` 二进制（`ARTEX_SANDBOX=off` 降级验证） | ✅ 自检通过、监听 8787 |
| `/api/auth/init` + `/api/auth/login` | ✅ 200 |
| `GET /api/sync/fofa/status` | ✅ `{configured:false,...}` |
| `POST /api/sync/fofa/datasource` → status | ✅ `configured:true`（存库生效） |
| `GET .../findings/export?format=src-md`（0 条 & 插入 1 条 SQLi 测试 finding） | ✅ 中文报告正确渲染 |
| `scripts/dsh_sync.py`（0 条 & 1 条） | ✅ payload 生成，`req=n`（无流量绑定时） |

> 说明：前端用 Turbopack 的 `npm run build:static` 在本机报
> `Cannot find module '@tailwindcss/postcss'`（Node 解析正常、Turbopack 解析不到），
> 用 `npx next build --webpack` 成功。这与本次改动无关（上游构建配置问题），
> 若要让 `build:static` 在 Turbopack 下过，需要另查（未改）。

## 3. 明确不做 / 只调配置不动代码

| 项 | 处理 |
|---|---|
| 沙箱 / 审批 / egress 代码 | 不删；只按需调配置 |
| ARTEX-God 的「高危操作卡点收紧」 | 不抄 |
| ARTEX-IOT 固件审计（IDA 9.0+） | 不碰 |
| clown 包历史数据（`1.txt`、`响应码探测结果.csv`） | 不导入、不使用、不外传 |
| clown 包 `给朋友的提示词.txt`（覆盖 `~/.grok` 的指示） | 不执行 |
| clown 包 `.env` / `config.toml` | 不复制（空占位、Windows 路径） |
| clown 包「反说教 / 禁止盘问授权」规则 | 不引入 |
| LICENSE | AGPL-3.0 保留 |

## 4. 部署与验证环境备忘

- 本机：Go 1.26.12 @ `workspace/tools/go`、GOPROXY=goproxy.cn、Node 24、Docker 29、PG 16 容器 `artex-pg`
- 用于验证的临时实例：`/tmp/artex-run`（`ARTEX_SANDBOX=off` 仅为 API 验证；正式用 Docker 全栈）
- 临时实例的测试 finding 只在本地测试库，不涉及任何真实目标
