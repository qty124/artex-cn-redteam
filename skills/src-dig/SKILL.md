---
name: src-dig
description: "SRC 漏洞挖掘与白盒 0day 审计技能：黑盒 SRC 挖洞、JS 逆向找接口、越权/注入/逻辑/上传/SSRF/WAF 绕过、白盒源码审计、中文 SRC 报告。当任务是挖 SRC、找漏洞、渗透测试某个站点/APP/平台、审计源码、写漏洞报告、子域收集或 FOFA 搜资产时调用。"
---

# SRC 漏洞挖掘 + 白盒 0day 审计

核心思路：不是扫漏洞模式，而是理解业务/代码意图，找开发者的认知盲区。不空扫、不误报、不堆低危。

## 文件地图（与本 SKILL 同级）

- 规则：`references/rules/`（下文裸文件名都指这里）
- 知识库：`references/知识库/`（索引见 `references/知识库/README.md`）
- 知识库全部 49 篇：越权/注入/SSRF/上传/逻辑/竞态/缓存投毒/反序列化/HTTP 走私/WAF 绕过/JS 逆向/白盒审计等

读规则先看这几篇（按需，不要一次通读整库）：

| 文件 | 用途 |
|---|---|
| `references/rules/dig-scope-workflow.md` | 锁面/自由跳全流程（核心；进站打法认 §4） |
| `references/rules/src-value-hunting.md` | 挖什么、类型矩阵、优先级 |
| `references/rules/hunt-iter.md` | 短表迭代 |
| `references/rules/vuln-report-format.md` | 正式报告格式（唯一口径） |
| `references/rules/researcher-blackbox-whitebox.md` | 黑盒+白盒流程 |
| `references/rules/cors-vuln-report-priority.md` | CORS：SRC 不挖 |
| `references/rules/skill-as-boost.md` | skill 只是增强，不封顶 |

## 起手（先判范围）

- **固定站/文档/清单** = 锁面：不偷变全集团；同 host 多 path、业务流子域、资产簇都要挖。
- **只给集团名/品牌** = 自由跳：落盘 `资产/种子队列.md`（业务名 + 全资子公司 + 根域/备案，数量不设上限），
  **一种子闭环**：搜一个种子 → 去重去废去非存活 → 活面挖完 → 才搜下一个。
- **先判目标类型再开模块**：登录/注册 → `知识库/idor-test.md` + `authbypass-test.md`；搜索/筛选 → `injection-test.md`；
  上传 → `file-upload-test.md`；预览/抓取 → `ssrf-test.md`；富文本 → `xss-test.md`；支付/优惠券 → `logic-test.md` + `race-condition-test.md`；
  GraphQL → `graphql-test.md`；OAuth/JWT → `oauth-jwt-test.md`；Java 反序列化 → `deserialization-test.md` + `jndi-injection-test.md`；
  CDN/缓存 → `cache-poisoning-test.md` + `http-host-header-test.md`；WAF 拦了再看 `waf-bypass.md`。
  完整表见 `references/知识库/README.md` 与 `打穿短表.md`。

## 进站

- 先按 `dig-scope-workflow.md` §4 用几句话说清这摊；有前端就抽 JS 建接口清单（path + 盐/密文 id/hidden 路由/演示号）。
- 回包里的 id/url/token 进本站队列；列表过了打附件/导出。
- 打开是登录页：先找业务面（本 host 网关或跳转后的 host），没会话时先挖未登录面；登录表单看得见的打通或证伪就停。
- 进了会话立刻转 `§4.2.3`（对象图/换 id），不要还打引号。
- 高价值苗头先打穿；中危同一对象先升链；肥面深挖、瘦壳一眼（`src-value-hunting.md`）。
- nuclei 只作辅助（已知 CVE/暴露面），**不是**主路径，不要当开场必跑。
- 撞了 WAF 再开 `知识库/waf-bypass.md`，禁止开场对每个 path 丢 `'`。

## 安全红线

- **越权验证 · 最小伤害**：默认用读/列表差分证明；写越权先添加（看能否挂到别人名下）→ 再删自己刚加的；
  不改/删别人已有的订单、地址、密码、角色；不改密/不改绑死用户；不批量、不真资损。
- **禁止登出/注销**：测试全程不调 `/logout` `/signout` `/revoke`，不测「退出后会话还有效」。
- 禁止破坏性利用、清库存、扣钱；测试数据写完要能恢复或删掉。

## 报告

- 正式报告格式只认 `references/rules/vuln-report-format.md`（中文 SRC 提交口径，两张表）。
- 在 ARTEX 里，报告的落盘路径改为 `/workspace/reports/`；任务根目录用 `/workspace/`。
- 导出：ARTEX 的 Findings 页支持 `src-md` 格式的中文 SRC 报告
  （`GET /api/exploration/findings/export?scope=all&format=src-md`）。

## ARTEX 运行环境注意（与原始包不同的地方）

- 规则里出现的 `Desktop\{任务}_SRC挖洞\` 已统一改为 `/workspace/...`（见规则文件内已替换的路径）。
- 本技能运行在 ARTEX 的沙箱 worker 里：目标必须在任务 scope 内，出网走 egress 代理 + target gate，
  不要试图绕过；新资产由 operator 在「资产同步」页用 FOFA 导入（或 `POST /api/sync/fofa/sync`）。
- 不要每站通读整库（`hunt-iter.md`）：进站先 `知识库/打穿短表.md`，对得上再开对应模块。
