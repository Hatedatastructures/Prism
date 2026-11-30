---
name: prism-coding-style
description: 需要判定 Prism 命名、签名、接口契约写法与排版是否合规，或门禁报出风格类问题需要区分真违规与假阳性时使用。
---

# Prism 代码风格执行（Claude Code 适配层）

规范正文在 `.agents/skills/prism-coding-style/SKILL.md`。**执行前先读取该文件**，按其中的范围、步骤、边界和验证要求执行；本文件不复制规则正文，避免两处漂移。

Codex 及其它读取 `.agents/skills` 的代理直接加载权威副本。Claude Code 当前只从 `.claude/skills` 发现技能，因此保留本壳作为入口。

相关仓库规范见 `Docs/Prism/CodingStyle.md` 与 `Docs/Prism/Ownership.md`。