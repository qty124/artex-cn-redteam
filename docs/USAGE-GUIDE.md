# 怎么把这套二开后的 ARTEX 用出最大效果

> 面向：个人 / 小团队做授权 SRC 漏洞挖掘（挖高危漏洞 → 交平台 → 沉淀自己的资产与经验）。
> 基线：`BaaRai/ARTEX` v0.7.2 之后 + 本仓库二开（`feat/cn-redteam-pack` 分支）。

## 0. 一句话

**不要让 Agent 自由撒网，要你喂给它「对的目标 + 对的证据要求 + 正确的复盘闭环」。**

二开加的东西，都是为了让这条链路顺起来：

```
FOFA 测绘 → 建任务（scope/预算/模型） → src-dig 技能带队进站 → 找到证据化 finding
      → 中文 SRC 报告 → 同步进 DSH redteam 库 → 提交 / 被打回 → 复盘写进知识库
```

## 1. 二开给 ARTEX 加了什么（你的「新武器」）

| 能力 | 在哪 | 用法 |
|---|---|---|
| FOFA 资产同步 | 页面 `资产同步 → FOFA`；API `/api/sync/fofa/*` | 填 email + API key，FOFA 语法检索 → 预览 → 导入资产图（单次上限 5000） |
| 中文 SRC 报告 | `POST/GET /api/exploration/findings/export?scope=all&format=src-md` | 导出中文可提交报告（标题/等级/URL/描述/复现/证据/原始请求响应） |
| src-dig 技能 | `skills/src-dig/`（SKILL.md + 49 篇知识库 + 7 篇规则） | Agent 会按它「先判范围 → 短表 → 进站 → 对象图/换 id → 报告」 |
| webshell 技能 | `skills/webshell/` | 冰蝎/哥斯拉马的上传与验证 |
| credential-attack | `skills/credential-attack/` | 最小字典弱口令、离线破解、凭据复用 |
| cn-recon | `skills/cn-recon/` | FOFA / ICP / 小程序测绘 |
| iot-protocols / mqtt-iov | `skills/iot-protocols/`、`skills/mqtt-iov/` | Web 之外：工控/IoT/MQTT/车联网 |
| suo5-tunnel | `skills/suo5-tunnel/` | RCE 之后的隧道入口（进内网） |
| DSH 同步 | `scripts/dsh_sync.py` | 把 ARTEX findings 转成 DSH `redteam_vuln_add` payload（带原始请求） |

## 2. 起步：部署

### 路线 A：Docker（推荐，资源够的机器）
```bash
cd artex-review/artex
cp .env.example .env      # 必填 POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN，建议填一个 LLM key
# 或：在 UI 里「系统 → LLM」配置模型（OpenAI 兼容 / Anthropic / Ollama 均可）
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# 打开 http://127.0.0.1:8787 → /setup 用启动日志里的 setup token 初始化管理员
```

### 路线 B：本机二进制 + 外部 PostgreSQL（资源紧时，例如 2C2G）
```bash
# 1) 起一个 postgres（docker 或本机装）
docker run -d --name artex-pg -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=xxx \
  -e POSTGRES_DB=artex -p 127.0.0.1:5432:5432 postgres:16-alpine

# 2) 编译（Go >= 1.26；本机用 goproxy.cn）
go build -o artex ./cmd/artex          # 带 UI 要 -tags embedui 并先构建 web
# 3) 运行
ARTEX_PG_HOST=127.0.0.1 ARTEX_PG_PORT=5432 ARTEX_PG_USER=artex ARTEX_PG_PASSWORD=xxx \
ARTEX_PG_DBNAME=artex ARTEX_PG_SSLMODE=disable ARTEX_BIND_ADDR=127.0.0.1:8787 \
ARTEX_SANDBOX=off ./artex
```
> 注意：`ARTEX_SANDBOX=off` 只适合调试/验证；正式跑任务请用 Docker 路线的 sandbox worker
> （隔离和出网策略都在那）。

看 `artex` 启动日志里的 `Setup token`，打开 `/setup` 设置管理员密码。

## 3. 标准工作流（从 0 到交洞）

### 第一步：收资产（喂对目标）
1. `系统 → 设置 → 全局代理` 配好（如果 FOFA / 目标要走代理）。
2. `资产同步 → FOFA`：填 email + API key（保存后状态会显示 Ready/Configured）。
3. 用**窄**语法先摸清目标：`domain="target.com"`、`icp="京ICP备..."`、`cert="target.com"`。
   预览 → 确认资产 → 导入（`size` 建议先 ≤1000 条）。
4. 新出现的子域/根域会让 Agent 在任务里继续展开（src-dig 的「种子队列 / 自由跳」规则）。

### 第二步：建任务（决定这一次能不能出成果）
- **目标/scope 写窄写准**：只放这一次授权范围内的域名/IP；scope 外的目标 Agent 会被挡住。
- **选模型**：建议用 Anthropic/OpenAI 旗舰或口碑好的兼容模型；最便宜的模型产出的「确认漏洞」多半是误报。
- **给预算**：`ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS`（或在任务里设），限住成本。
- **描述里写清楚**：目标类型、业务（登录/支付/上传/API）、你想找的洞（RCE/未授权/IDOR/SSRF/注入/上传…），
  以及「只报有证据、可复现的高危」。

### 第三步：打
- Agent 会读 `skills/src-dig/SKILL.md`，按 `references/rules/dig-scope-workflow.md` 走：
  锁面 / 自由跳 → `知识库/打穿短表.md` → 对得上就开对应模块（IDOR/上传/SSRF/注入…）。
- **它的核心要求：先读/列表差分，写越权先添加再删自己加的**——全程不登出、不真资损。
- 它会的：JS 逆向抽接口、对象图/换 id、GraphQL、OAuth/JWT、HTTP 走私、缓存投毒、反序列化、WAF 绕过…
  （全部在 `skills/src-dig/references/知识库/` 里）
- 门禁：每次越 scope 的操作会被拦；一个任务里别急着放行所有。

### 第四步：看结果 —— 先看「验证状态」，再看标题
- 每个 finding 有 `verification_status`（verified / unverified / blocked …）和绑定的流量证据。
- **只信 verified + 有原始请求/响应**的；`unverified` 只当线索。
- 用「Findings → 导出」：
  - `format=src-md` → 中文 SRC 提交报告（先看一遍再交）；
  - `format=md-zip` → 每洞一个 md + `evidence/<id>/<binding>/request.http|response.http`（原始报文，可贴 Burp）。

### 第五步：交平台 + 同步回 DSH
```bash
python3 scripts/dsh_sync.py --base http://127.0.0.1:8787 \
  --user admin --password 'XXX' --out ./dsh_sync_out
```
生成：
- `dsh_sync_out/src_report.md`（中文 SRC 报告）
- `dsh_sync_out/dsh_vuln_payloads.json`（每条含 title/severity/evidence/target/request/response，
  可直接喂给 DSH 的 `redteam_vuln_add`）
- `dsh_sync_out/summary.json`（哪些有流量证据）

在平台交点之后，把 finding 的 `report_state` 更新为 submitted/accepted/rejected/duplicate，
方便下次知道哪类洞有效。

### 第六步：复盘 —— 这才是「最大作用」的来源
- 把平台**已接受**的洞的成因、入口、payload 补进 `skills/src-dig/references/知识库/` 某一篇
  （或新开一篇），下次 Agent 就会自动带上你的经验。
- 把打偏/误报的原因写进 `references/rules/`（例如「某类登录口别浪费时间」）。
- 每次任务结束看一眼 `task lessons` / `dreamer` 页面，挑有用的沉淀成 skill 或规则。

## 4. 让命中率更高的 8 条经验

1. **目标选择 > 努力**：选边界资产（VPN/OA/运维平台/对外中间件/上传点/暴露数据库），
   别拿一个纯静态官网耗 10 万 token。
2. **先铺面，再深挖**：FOFA 收全 → 资产图建全 → 再选最肥的几个（登录口、接口、上传、支付）。
3. **一条线打穿**：一个资产找到入口后，把它的业务流、角色、对象（ID 换一换）、接口全量试完。
4. **低噪声**：不让 Agent 全量扫；WAF 拦了才看 `waf-bypass.md`；别对每个 path 丢 `'`。
5. **证据优先**：要求 Agent 绑定原始请求/响应；没证据的发现一律降级，不交。
6. **别迷信模型结论**：每条 verified 都人工复核一次再提交——SRC 平台最烦误报。
7. **去重**：同一个洞/同根因只报一次；平台已报过的先查。
8. **成本**：任务预算 + 选中等价位模型 + 夜间跑批；把「贵的模型」留给最后 exploit 阶段。

## 5. 常见坑

| 现象 | 原因 | 处理 |
|---|---|---|
| FOFA 状态 `Configured` 不 `Ready` | key/email 不对或网络不通（全局代理） | 检查 key，重存；看代理 |
| 任务不出洞、只堆未授权读 | 只打了浅层页面 | 看 `src-value-hunting.md`；给更窄的目标 + 更明确的漏洞类型 |
| Agent 说「已确认」但证据是它自己写的 | 服务端有验证字段/证据绑定，但没有真正复现 | 只收 `verified`，并用 `md-zip` 看 request.http |
| 任务卡在 scope 审批 | scope 规则没放行 | 在任务/公司 scope 里补目标 |
| 内存不足/容器被杀 | 1.7G 跑不动 worker | 用 2C2G 以上机器；本机只做代码/测试 |
| `proxy.golang.org` 超时 | 网络 | `GOPROXY=https://goproxy.cn,direct` |
| npm 缺 @tailwindcss | 本机 `npm config omit=dev` | `npm install --include=dev` |

## 6. 合规

- 只在**授权范围**内使用（SRC 平台给的授权书/范围为准），不扫 public 靶标之外的目标。
- AGPL-3.0：自己用没问题；对外分发或以网络服务提供需开源改动。
