---
name: debug-cpp
description: 排查 Prism C++ 崩溃、协程挂死、协议交互错误、连接关闭异常或性能抖动时使用。
---

# C++ 运行时诊断（Claude Code 适配层）

规范正文在 `.agents/skills/debug-cpp/SKILL.md`。**执行前先读取该文件**，按其中的范围、步骤、边界和验证要求执行；本文件不复制规则正文，避免两处漂移。

Codex 及其它读取 `.agents/skills` 的代理直接加载权威副本。Claude Code 当前只从 `.claude/skills` 发现技能，因此保留本壳作为入口。

相关仓库规范见 `Docs/Standards/Coding.md` 与 `Docs/Standards/Ownership.md`。