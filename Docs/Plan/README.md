# Prism 全协议优化 Plan

本目录是 Prism 全协议性能与正确性工作的当前计划入口，采用 Prism Goal Pack v3.0（2026-11-13）。目标数值只以 [Goal.md](Goal.md) 为准；当前事实和证据状态见 `TaskWorkspace/TransportAllProtocols/State.md`。

## 读取顺序

1. [Goal.md](Goal.md)：目标、边界和收口要求。
2. 当前 State：`TaskWorkspace/TransportAllProtocols/State.md`（本机 Git 忽略工作区）。
3. [Dispatch.md](Dispatch.md)：主会话调度、写入归属和验收规则。
4. [Validation.md](Validation.md)：按当前行动读取测量或正确性章节。
5. [Tasks.md](Tasks.md)：创建任务卡、提交证据或退回修订时使用。
6. [Prompts.md](Prompts.md)：主会话、子任务、恢复、纠偏和阶段轮转提示词。
7. [Guide.md](Guide.md)：本包的使用说明。
8. [Templates/State.md](Templates/State.md)：只在状态文件不存在或补齐字段时使用，不能覆盖现有 State。
9. [Converge-20261202.md](Converge-20261202.md)：数据面并行设计收口施工图；Transport/relay/TLS 施工前必读。`Debt-20261201.md` 的转发选路收敛部分以该文为准。

启动提示词的纯文本副本是 [Start.txt](Start.txt)。

## 任务卡、State 与执行产物

任务卡默认不单独建文件。主会话把 [Tasks.md](Tasks.md) 的最小任务卡写入 `TaskWorkspace/TransportAllProtocols/State.md` 的“当前任务”或“协作任务表”，或直接把任务卡作为派发消息发给执行者。State 由主会话单写；执行者只返回证据型提交，不直接改 State。需要长期保留某张卡时，写入 `TaskWorkspace/TransportAllProtocols/Tasks/<TaskId>-r<Revision>.md`，同一时间只保留当前活动卡，完成验收后保留历史 revision。

执行产物按以下目录存放：

- 当前构建输出：`build/`，只使用现有构建树。
- 一次性运行目录：`build/<TaskSlug>-YYYYMMDD-HHMMSS-<32hex>/`。
- 最终性能或验证报告：`Scripts/Performance/<Task>-<YYYYMMDD>.md`。
- 原始证据：`Scripts/Performance/<Task>-<YYYYMMDD>-evidence/`，或上述唯一 `build/` 运行目录。
- 任务状态与交接：`TaskWorkspace/TransportAllProtocols/State.md`。
- 阶段历史：`TaskWorkspace/TransportAllProtocols/Phases/`。
- 任务卡与提交模板：`Docs/Plan/Tasks.md`。
- 阶段轮转：当前 State 超过 200 行 / 64 KiB 或阶段结束时，按 `Dispatch.md` 8.1 归档到 `Phases/`。
- 子代理槽位：最多 4 个，优先复用；State 记录最后使用时间，闲置 30 分钟或阶段轮转时清理。

交接顺序：主会话写任务卡并登记写入 owner → 执行者按卡工作并返回证据 → 主会话核对 diff、原始结果和输入身份 → 主会话更新 State 中的任务状态、假设结论和 keep/revert/defer → 再决定是否继续下一项。实现者不能独自签收关键改动。

## 迁移记录

- 2026-11-13：将外部下载的 Prism Goal Pack v3.0 迁入本目录，并把包内 `Docs/Prism/...` 引用改为 `Docs/Plan/...`。
- 文件名已改为短名：`Goal.md`、`State.md`、`Dispatch.md`、`Prompts.md`、`Tasks.md`、`Validation.md`、`Guide.md`、`Start.txt` 和 `Templates/State.md`。
- 新建 Git 忽略的本机任务工作区 `TaskWorkspace/`；任务卡和交接 State 都在该目录完成。
- 旧版 Goal 已按用户要求直接删除，不再保留归档副本。
- 原有真实 State 未被模板覆盖，已移入本机 Git 忽略的 `TaskWorkspace/TransportAllProtocols/State.md`；历史状态、决策和证据引用保持原文。
- 旧的 `TransportDecisions.md`、`TransportM1Goal.md` 和 `TransportRewriteTask.md` 已按用户要求从 `Docs/Prism/` 直接删除，不再保留副本。

## 来源校验

以下 SHA256 对应迁入前的外部原始文件，用于核对迁移没有丢失来源内容；表内是下载时的旧文件名，当前文件已改为上方的短名：

| 原始文件（旧名） | SHA256 |
| --- | --- |
| TransportAllProtocolsGoal.md | `0E531992D82D99A0B517794230BF06185D8A77D68712E96ECC656DC3ADD4133F` |
| TransportAllProtocolsState.template.md | `E3DEC4F0D64EFEF42D3F1CDBBDEF6CFAC11EB008B1443712507464A86468743C` |
| TransportPrompts.md | `08F318E1032097D59266C1D1041CEDFED34A3B7985B6825D0948A33A2A81A25A` |
| TransportTaskTemplates.md | `5E8F8AFAE4DE58F295C6C10FC1DC1264A071F8E2794738F778A6C4AC1AEF4A21` |
| TransportValidation.md | `FCEEFD6F929324C0994A24F7D6AF1A42FD40C8F9194DD82D2B38A923B76AFAE9` |
| TransportAgentExecution.md | `76491088FA27A319DE6BF6562FF199DC86844BD58EF67B0830D4CAD8523C0614` |
| PrismGoalPack-Guide.md | `41150C5AAB6C2F548458CE23DAB3D50C7DC993D591D0B865EBDAA11E5C9D0BE6` |
| PrismGoalStartPrompt.txt | `86AE4E93FC5EF0D5124AEE517B8E1AE59AE636D499FEA4F46C56C06128F9F6EC` |

迁入后的文件只做了路径前缀改写，没有改变 Goal、规则、模板或验证方法的内容。
