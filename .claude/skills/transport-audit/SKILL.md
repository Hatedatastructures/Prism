---
name: transport-audit
description: 修改 Prism 传输分帧、padding、流控、多路复用、双向转发、半关闭、流量统计或 UDP 出站关联时使用。检查帧和流状态、背压、超时与结束次序。
---

# 传输数据面审计（Claude Code 适配层）

规范正文在 `.agents/skills/transport-audit/SKILL.md`。**执行前先读取该文件**，按其中的范围、步骤、边界和验证要求执行；本文件不复制规则正文，避免两处漂移。

Codex 及其它读取 `.agents/skills` 的代理直接加载权威副本。Claude Code 当前只从 `.claude/skills` 发现技能，因此保留本壳作为入口。

相关仓库规范见 `Docs/Standards/Coding.md` 与 `Docs/Standards/Ownership.md`。
