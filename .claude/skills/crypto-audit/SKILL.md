---
name: crypto-audit
description: 修改 Prism AEAD、X25519、HKDF、BLAKE3、密钥派生、随机数、证书处理，或协议认证、salt、nonce、时间戳与 AEAD 首包时使用。按协议和实现审查密码学边界与重放边界。
---

# 密码学与重放审计（Claude Code 适配层）

规范正文在 `.agents/skills/crypto-audit/SKILL.md`。**执行前先读取该文件**，按其中的范围、步骤、边界和验证要求执行；本文件不复制规则正文，避免两处漂移。

Codex 及其它读取 `.agents/skills` 的代理直接加载权威副本。Claude Code 当前只从 `.claude/skills` 发现技能，因此保留本壳作为入口。

相关仓库规范见 `Docs/Standards/Coding.md` 与 `Docs/Standards/Ownership.md`。