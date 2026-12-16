# ARTEX 二开生态调研（2026-12-15）

> 目的：为个人 SRC 高危漏洞挖掘找「能取长补短」的二开思路。
> 基线：`BaaRai/ARTEX` main @ `00708a2`（v0.7.2 之后）。所有对比源码见 `artex-review/others/`。

## 0. 结论先行

1. 上游有三条流派，**以 BaaRai/ARTEX 为基线最稳**：维护最活跃、安全修复最完整（30 条 GHSA，全部修在 0.7.2），
   有沙箱 worker + egress 代理 + 审批门。其他 fork 多数基于更老的 `v0.3.15`。
2. 真正值得抄的四样：
   - **FOFA 资产同步**（ARTEX-God，~600 行 Go）—— 直接对上「测绘」需求，省得自己写
   - **多语言输出层的做法**（artex-global）—— 只切面向用户的输出，推理提示词保持原语言
   - **IoT / MQTT / 卫星 skills**（ARTEX-God，纯 Markdown，可直接搬）
   - **轻量部署思路**（jaykwok 的 SQLite 内嵌 / WSARTEX 的免 Docker 启动器）
3. 对「个人 SRC 高危 → 交平台」这个目标，建议先做 **FOFA 接入 + 中文 SRC 报告**，其余按需。
4. 安全提醒：存在「被投毒版 ARTEX」在 `/api/auth/login` 的 `captcha` 字段里留后门的检测 skill
   （ARTEX-God 的 `artex-auth-rce`）。已核对我们的基线：`server/auth.go` 的 login 只接收
   `username` / `password`，无 `captcha` 字段 —— **干净**。

## 1. 版本谱系

| 仓库 | 基于 | 星 | 定位 / 独有 | 最近更新 |
|---|---|---|---|---|
| `BaaRai/ARTEX` | 社区延续（英文重写） | 42.3k | 沙箱 worker、egress 代理、审批门、探索/资产双图；30 条 GHSA 修复 | 2026-12-15 |
| `RuoJi6/ARTEX` | 原始开发者（自称） | 3.9k | 中文原版延续 | 2026-12-15 |
| `jiwoochris/artex-global` | 原版 | 6.5k | 5 语言（英/韩/中/西/日）输出层，防御/检测材料（Sigma 等） | 2026-11-19 |
| `Xiao1an/ARTEX-God` | v0.3.15 | 209 | **FOFA 同步**、getshell 后渗透、IoT/MQTT/卫星 skills、selfupdate、llmerrors 策略 | 2026-11-30 |
| `buobo/ARTEX-IOT` | ARTEX-God | — | IoT 固件审计：解包 / IDA 反编译 / PoC / 录屏 | — |
| `jaykwok/ARTEX` | v0.3.15 | 216 | 自维护分支；**SQLite 内嵌**、CloudWeGo Eino ADK、React19/Vite、StealthCDP | 2026-12-14 |
| `willsurpass/WSARTEX` | 原版 | 170 | **免 Docker** 的 `start.py` 启动器；内置 norma SDK 源码 | 2026-11-11 |
| `sharenjun/ARTEX-main` | 原版 | 165 | ScopeSentry 后台同步、大分页恢复 | 2026-11-02 |
| `Hinln/ARTEX` | v0.3.15 | — | 0.3.15 备份镜像，仅参照 | — |

## 2. 值得借鉴的点（按对「个人 SRC 高危」的价值排序）

### ① FOFA 资产同步（ARTEX-God） ★最值得
- 文件：`server/sync_fofa.go`（521 行）、`db/collections.go`（82 行）、`server/collections.go`
- 做法：admin 在「资产同步」页填 **email + API key**（存 `settings` 表，掩码回显）；
  用 FOFA 语法检索，预览后把结果归并进资产图；固定字段
  `host,ip,port,protocol,domain,title,server,icp`；单次最多 5000 条入库、预览 100 条；走全局代理、不走 MITM。
- 为什么抄：直接呼应「测绘」需求，且与我们 0.7.x 的 `server/sync_scopesentry.go` 同构，可照它改写。
- 注意：v0.3.15 与 v0.7.2 差距很大，照抄会编译不过，得按新接口适配。

### ② 输出层多语言（artex-global）
- 做法：**推理提示词保持原语言**（保住 benchmark 表现），只把面向用户的输出
  （findings / summaries / reports / chat）强制切到所选语言；语言由设置里一小段固定指令生效。
- 为什么抄：我们要的「中文 SRC 报告」就是它这个思路的简化版 —— 不动推理，只改输出层。

### ③ IoT / MQTT / 卫星 skills（ARTEX-God） ★纯文本可直接搬
- `skills/iot-protocols`（CoAP / Modbus / BLE / Zigbee / UPnP / AMQP…）
- `skills/mqtt-iov`（MQTT broker、车联网 TSP、按 VIN/设备 ID 下发指令）
- `skills/satcom-recon`（VSAT / 卫星调制解调器管理面 + SDR 被动捕获）
- 直接 COPY 进 `skills/`，不需要 Go 编译；覆盖 SRC 里 Web 之外的资产面。

### ④ 轻量部署（两个思路）
- jaykwok：**内嵌纯 Go SQLite**，不依赖 PostgreSQL；另有 StealthCDP（更隐蔽的浏览器自动化）。
  对 1.7G 内存的小机器友好，但把 PG 换掉是大改造。
- WSARTEX：`start.py` 一把梭起前后端（免 Docker）。可借鉴来做一键启动脚本。

### ⑤ 其它小件（ARTEX-God）
- `selfupdate/`（自动拉 GitHub 更新）、`llmerrors/policy.go`（LLM 错误按状态码配置）
- `server/update.go`

### ⑥ 反面教材：不要照搬的
- ARTEX-God 的「高危操作卡点收紧」：更严的拦截 —— 与我们「现在管太死」的诉求相反。
- ARTEX-IOT 的固件审计：依赖 IDA 9.0+ / 版权授权，与 SRC Web 目标相差太远，先不碰。
- 备份镜像类仓库（Hinln 等）：只作参考，不当基线。

## 3. 建议给我们的路线（v0.2，SRC 高危导向）

| 阶段 | 内容 | 依赖 | 状态 |
|---|---|---|---|
| P1 | **移植 FOFA 同步**：`sync_fofa.go` 按 0.7.2 接口适配（设置项 + 预览 + 入库 + 路由 + 前端页） | Go ✓ 已装 | 明天定 |
| P2 | **中文 SRC 报告**：findings → 中文提交格式（标题/等级/类型/URL/复现/原始请求/影响/修复建议） | Go | 明天定 |
| P3 | **搬 skills**：cn-recon / iot-protocols / mqtt-iov / webshell / credential-attack | 无 | 明天定 |
| P4 | **DSH 互通**：ARTEX findings → DSH `redteam_vuln_add` / 资产 / 报告 | 两边 API | 明天定 |
| P5 | 本机起全栈（或 2C2G 服务器），端到端跑一个授权资产 | docker + 资源 | 明天定 |

## 4. 本机验证结果（今晚已完成）

- Go **1.26.12** 已装到 `workspace/tools/go`（不动系统目录）。
- `go mod download` 走 **goproxy.cn**（proxy.golang.org 不可达），全部成功。
- `go build ./...` **通过**：2 分 34 秒，内存 1.7G + 4G swap 扛得住。
- 源码：`artex-review/artex`（分支 `feat/cn-redteam-pack`）；对比源码：`artex-review/others/artex-god`（浅克隆）。

## 5. 相邻 AI 渗透框架（补充调研）

| 项目 | 星 | 亮点 | 对「SRC 高危」可借鉴 |
|---|---|---|---|
| `xalgorix/xalgorix` | 1.6k | Go；22 阶段方法论；**独立 verifier 重新利用每条发现**；CVSS、PDF 报告 | 「检测 ≠ 证明」，他们先复现再报 |
| `Armur-Ai/Pentest-Swarm-AI` | 3.5k | 蜂群 blackboard；**非 LLM 的验证 oracle（OOB/差分/时序）**；每条确认给出可运行 Python PoC + 回执 | 用非 AI 证据判定高危，避免模型自说自话 |
| `H-mmer/pentest-agents` | 1.4k | bug bounty 框架：**16 个 SRC 平台的 scope/policy/查重/草稿/提交** MCP；`/validate → /chain → /report → /dupcheck → /submit`；报告质量评分 | 提交流程 + 查重，正好接我们 P4 的 DSH 互通 |
| `KeygraphHQ/shannon` | 54k | Web/API；**「No exploit, no report」**，只收录有可复现 PoC 的漏洞；SARIF 输出 | 报告门槛：没 PoC 不进报告 |

对我们最有用的三条（补进 P2/P4）：
1. **独立复核**：ARTEX 已有 evidence / verification 字段，可再加一层「二次复现」判定（或借用 Pentest-Swarm 的 OOB/差分/时序 oracle）再进报告。
2. **提交前查重 + 报告质量评分**：学 pentest-agents，报告写好后自评（如 <7 分打回）。
3. **报告门槛**：只收「有可复现 PoC」的 finding，宁少勿滥，提高 SRC 审核通过率。
