---
name: credential-attack
description: "当已发现登录入口（SSH/FTP/数据库/Web 后台/中间件/内网服务）需要验证弱口令或复用已有凭据时调用。覆盖在线弱口令、离线哈希破解、凭据复用与最小尝试纪律。"
---

# 凭据攻击：弱口令、离线破解与凭据复用

## 边界（先读）

- 只对任务 scope 内、明确授权的资产做口令尝试。
- **最小尝试**：先试少量字典（最常见 10-50 个）再决定加量；有锁定策略立刻停。
- 不要造成账号锁定/业务中断；测试账号优先，不碰生产管理员账号的批量尝试。
- 在线爆破前记下噪声影响：目标是否有 WAF/失败锁定/日志告警。

## 1. 在线弱口令

常用工具（若镜像未装，先用 python3/curl 手写小字典测试，或让 operator 提供）：

```bash
# SSH / FTP / RDP / SMB / MySQL / MSSQL / PostgreSQL
hydra -L users.txt -P pass.txt -t 2 -V ssh://10.0.0.5
hydra -l admin -P pass.txt -t 2 -V http-post-form "http://10.0.0.5/login:user=^USER^&pass=^PASS^:F=invalid"
```

- 字典：先 10-50 条常见口令（admin/admin, admin/123456, root/root …），再扩。
- 遇到 429/锁定/验证码 → 停，记录结论；换攻击面（如无密码重置、默认口令、凭据泄露）。
- Web 后台登录：先看默认口令、忘记密码、账号枚举；注意图形验证码/2FA 时转人工确认。
- 任何一次成功登录：记录账号、来源、权限级别、真实回显。

## 2. 离线哈希破解

已拿到 hash 时（配置文件泄露/数据库导出/内存转储）：

```bash
hashcat -m 1000 hashes.txt wordlist.txt --force    # NTLM
hashcat -m 0 hashes.txt wordlist.txt              # MD5
john hashes.txt --wordlist=wordlist.txt
```

- 先识别 hash 类型（`hashid`/`hashcat --identify`）。
- 优先用字典 + 规则，规模小、速度可控；不需要的不要长时间跑。
- 密码复用：同密码尝试其它服务/主机（低噪声），记录命中与失败。

## 3. 凭据复用与记录

- 拿到任何凭据先记录（host、username、口令/哈希、权限、来源），再横向。
- 复用前先验证该凭据在目标上的有效性（一次登录即可），避免反复无效尝试。
- 结论写入任务证据：账号来源、怎么拿到的、能做什么。

## 检查表

- [ ] 目标在 scope 内
- [ ] 尝试次数有限（最小字典），未触发锁定
- [ ] 成功的凭据有真实登录回显
- [ ] 失败的结论/锁定信号已记录
