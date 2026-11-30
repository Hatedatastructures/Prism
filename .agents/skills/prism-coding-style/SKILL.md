---
name: prism-coding-style
description: 需要判定 Prism 命名、签名、接口契约写法与排版是否合规，或门禁报出风格类问题需要区分真违规与假阳性时使用。
---

# Prism 代码风格执行

## 权威来源

规范正文只有一份：`Docs/Prism/CodingStyle.md`。本技能不复制规则正文，只负责在需要时取用并执行。

规则优先级：`AGENTS.md` > `Docs/Prism/CodingStyle.md` > `Docs/Prism/Ownership.md` > 本技能。

## 什么时候用

- 新增或修改 `Include/Prism/`、`Src/Prism/` 下的生产代码；
- 新增或修改 `Test/Prism/` 下的测试代码；
- 评审他人提交的风格、契约或所有权改动；
- 门禁脚本失败，需要判断是真违规还是已知假阳性。

## 执行顺序

1. 读取目标文件、相邻公共/私有头、所属模块 `CMakeLists.txt` 和相邻测试。
2. 按 `Docs/Prism/CodingStyle.md` 的"规则分级"区分**门禁**与**人工**两类条目。
3. 先跑与改动对应的门禁脚本；脚本结论可直接作为门禁项的结论。
4. 再逐条人工判断脚本覆盖不到的条目：公共接口契约语义、跨 `co_await` 捕获安全、热路径阻塞与开销、排版对齐。
5. 新增公共头、私有头或 `.cpp` 时同步 owner `CMakeLists.txt`；纯大小写改名使用两步法。

## 人工必查项

脚本查不到、必须自己判断的部分：

- 公共接口是否真的写清了所有权、输出/错误、取消、半关闭、最终关闭者和 executor。脚本只统计关键词命中，不验证语义正确性。
- PMR 容器的 resource 来源是否明确，移动到不同 resource 后是否仍假设 allocator 不变。
- 排版是否等价于 `clang-format --style=file` 的输出。

跨 `co_await` 捕获、热路径禁令与敏感数据清单见 `Docs/Prism/CodingStyle.md` 的对应小节，本技能不重复。

## 验证

按改动范围选择，不要盲跑全部：

```powershell
node Scripts/CheckPrismStyle.mjs
node Scripts/CheckPrismConventions.mjs
node Scripts/CheckPrismBoundaryEdges.mjs
node Scripts/CheckPrismReachability.mjs
node Scripts/CheckPrismDocPaths.mjs --include-docs
node Scripts/CheckPrismCitations.mjs --include-docs
node Scripts/CheckPrismSkillAnchors.mjs
& 'Scripts/CheckSkills.ps1'
```

报告结论时写明实际执行了哪些命令、覆盖哪些目录，以及哪些条目属于人工判断。脚本通过不等于风格合规。

修改源码结构后，若改动影响技能里声明的路径、符号、目录集合或词表，`Scripts/CheckPrismSkillAnchors.mjs` 会报出漂移项——以它的输出为准同步技能，不要绕过。

<!-- prism-anchor:style-gate-scripts
type=path-set
-->
Scripts/CheckPrismStyle.mjs, Scripts/CheckPrismConventions.mjs, Scripts/CheckPrismBoundaryEdges.mjs, Scripts/CheckPrismReachability.mjs, Scripts/CheckPrismDocPaths.mjs, Scripts/CheckPrismCitations.mjs, Scripts/CheckSkills.ps1, Scripts/CheckPrismSkillAnchors.mjs
<!-- /prism-anchor -->

## 边界

- 构建、测试、进程清理遵守 `AGENTS.md` 的授权边界。
- 不得为了让门禁变绿而放宽规则、改名规避检查、删除断言或延长 timeout。
- 规范与现状不一致时，先更新 `Docs/Prism/CodingStyle.md` 的规则或豁免说明，再改代码。

## 相关入口

- 所有权与异步生命周期：`Docs/Prism/Ownership.md`
- 工作流程与临时产物：`Docs/Prism/AgentExecution.md`
- 当前基线与整改顺序：`Docs/Prism/CodingStyle.md`
