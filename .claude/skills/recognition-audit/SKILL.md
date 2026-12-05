---
name: recognition-audit
description: 修改协议识别、preread、TLS ClientHello/ServerHello、ALPN、SNI、ECH、回落或 scheme 执行时，审查识别正确性、握手兼容性和数据保全。
---

# 协议识别与 TLS 审计（Claude Code 适配层）

规范正文在 `.agents/skills/recognition-audit/SKILL.md`。**执行前先读取该文件**，按其中的范围、步骤、边界和验证要求执行；本文件不复制规则正文，避免两处漂移。

Codex 及其它读取 `.agents/skills` 的代理直接加载权威副本。Claude Code 当前只从 `.claude/skills` 发现技能，因此保留本壳作为入口。

相关仓库规范见 `Docs/Standards/Coding.md` 与 `Docs/Standards/Ownership.md`。