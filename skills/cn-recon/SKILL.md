---
name: cn-recon
description: "国内资产测绘技能：用 FOFA 资产同步、ICP 备案信息、小程序/APP 线索把目标公司的对外资产收全。当任务需要绑定公司资产面、FOFA 搜资产、查备案/归属、或发散种子时调用。"
---

# 国内测绘：FOFA / ICP / 小程序

目标：把目标公司在互联网上的资产面收全、并落到 ARTEX 的资产图里。

## 已集成的能力（ARTEX）

- **FOFA 资产同步**（本仓库二开新增）：
  - 页面：`资产同步 → FOFA`（填 email + API key，保存后可用）
  - 接口：`GET /api/sync/fofa/status`、`POST /api/sync/fofa/datasource`、
    `POST /api/sync/fofa/query`（预览，最多 100 条）、`POST /api/sync/fofa/sync`（导入资产图）
  - 字段：`host,ip,port,protocol,domain,title,server,icp`；单次入库上限 5000 条
  - 走全局代理（fofa.info 不是渗透目标）
- 凭据存 `fofa.email` / `fofa.key` 设置项，**不要**把 key 写进提示词或聊天。

## FOFA 语法速查

- 按域名：`domain="target.com"`；按证书：`cert="target.com"`；按 ICP：`icp="京ICP备..."`；
- 按标题：`title="OA"`；按端口/协议：`port="443" && protocol="https"`
- 按 favicon：`icon_hash="..."`；按 IP 段：`ip="1.2.3.0/24"`
- 组合：`domain="target.com" && port="443"`，多个条件用 `&&`。
- 先窄后宽：从主域/品牌词开始，确认资产后再扩子公司/备案号；不要一上来全网撒。

## 种子队列

- 只给公司名：先落 `资产/种子队列.md`（业务名 + 全资子公司名 + 根域/备案号），
  一个种子闭环：搜 → 去重去废 → 活面挖完 → 下一个。
- 每搜到一个优质根域，回灌成新种子（`domain=R` 优先）。

## ICP 备案 / 小程序 / APP

- ICP 备案：可查公开备案查询站点或用 FOFA 的 `icp=` 字段；备案信息用于判断归属与主体范围。
- 小程序/APP：`knowledge/` 下的移动端技能（APK/IPA/小程序提取 API 与密钥）。
- 只把公开可见的信息当线索；归属证据写进资产 test/reason（T0/T1/T2）。

## 落库

- FOFA 导入的资产会归并进资产图（IP / 根域 / 子域 / HTTP 服务 / 其它服务）。
- 其它来源的资产：登记为主动/被动发现，标注 provenance 与 tool。
- 先收集、后评估：不要边收边打，资产收全再派漏洞发现。
