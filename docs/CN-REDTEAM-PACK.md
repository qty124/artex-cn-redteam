# ARTEX 二开方案 v0.2：个人 SRC 高危漏洞流水线

> 基线：`BaaRai/ARTEX` main @ `00708a2`（v0.7.2 之后） 分支：`feat/cn-redteam-pack`
> 依据：用户回答 1D / 2ABCD / 3 本机优先 / 4 个人使用 / 5 挖高危交平台、积累简历
> 配套调研：`docs/FORK-RESEARCH.md`（其它二开版本的可借鉴点）

## 1. 目标

把 ARTEX 改成一个**个人用的 SRC 高危漏洞挖掘流水线**：

```
目标域名/公司 → 收资产（FOFA/ICP）→ 找高危漏洞 → 中文可提交报告 → 同步回 DSH 红队库
```

优先级只有一个：**挖到能提交平台、写进简历的高危漏洞**（RCE / SQLi / 上传 / 未授权 / SSRF 等）。

## 2. 用户诉求映射

| 诉求 | 落到哪 |
|---|---|
| 1D 接进 DSH 红队工具链 | P4 DSH 互通（findings/资产同步） |
| 2A 缺内网/隧道/webshell/凭据 | P3 skills 补齐 |
| 2B 报告要中文、能交 | P2 中文 SRC 报告 |
| 2C 测绘不够（FOFA/ICP） | P1 移植 FOFA 资产同步（抄 ARTEX-God） |
| 2D 沙箱/审批太死 | 配置层放开（不删安全机制），按需调审批规则 |
| 5 高危交平台、积累简历 | 报告格式对齐 SRC 提交要求 + 高危过滤 |

## 3. 四个模块

### M1 FOFA / ICP 测绘接入（P1，抄 ARTEX-God 的 `server/sync_fofa.go`）
- 设置页存 FOFA email + API key（掩码回显）
- 关键词检索 → 预览 → 归并入资产图（可选关联公司）
- 字段：`host,ip,port,protocol,domain,title,server,icp`
- 需要按 0.7.x 的接口适配（可参照 `server/sync_scopesentry.go`）

### M2 中文 SRC 报告（P2，改 `report/` + 前端导出）
- 从 findings 生成中国 SRC 平台可提交格式：
  标题 / 危害等级 / 漏洞类型 / 受影响 URL / 复现步骤 / 原始请求响应（可贴 Burp）/ 影响说明 / 修复建议
- 只改“输出层”，推理提示词不动（学 artex-global 的思路）

### M3 skills 补齐（P3，纯 Markdown，直接写 `skills/`）
- `suo5-tunnel`（已写）、`webshell`、`credential-attack`
- 搬 ARTEX-God 的 `iot-protocols`、`mqtt-iov`
- `cn-recon`（FOFA/ICP/小程序）
- `cn-report`（中文报告口径）

### M4 DSH 互通（P4）
- ARTEX 的 findings / 资产 → 回写 DSH 的 `redteam_*` 库（漏洞/资产/证据）
- 或 DSH 建任务/发资产给 ARTEX（走 `/api/tasks`）

## 4. 分阶段与状态

| 阶段 | 内容 | 状态 |
|---|---|---|
| — | Go 1.26.12 装好、`go build ./...` 通过（2m34s） | ✅ 已做 |
| — | 二开生态调研 → `docs/FORK-RESEARCH.md` | ✅ 已做 |
| — | `skills/suo5-tunnel/SKILL.md` | ✅ 已写 |
| P1 | FOFA 同步移植到 0.7.2 | 待用户定 |
| P2 | 中文 SRC 报告 | 待用户定 |
| P3 | skills 补齐（含搬 IoT/MQTT） | 待用户定 |
| P4 | DSH 工具链互通 | 待用户定 |
| P5 | 本机 / 2C2G 起全栈跑通授权资产 | 待用户定 |

## 5. 部署选择

- 本机现在：Go ✓、Node 24 ✓、Docker 29 ✓、PG 16 ✓、内存 1.7G + 4G swap。
- `go build` 已通过 → **本机能编**。
- 全栈（pg + panel + runner + worker + egress）内存偏紧 → 要么本机试一试，要么开一台 2C2G 服务器。

## 6. 合规

- 只对**书面授权**目标使用（SRC 平台授权范围为准）；自建 scope 之外不碰。
- AGPL-3.0：自用可以；对外分发/网络服务需开源改动。
