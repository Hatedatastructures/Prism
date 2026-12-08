---
name: parse-proxylog
description: 用户要求分析 Prism 运行日志、连接故障、DNS 延迟、阶段序列或隧道性能时使用。
---

# Prism 日志诊断

## 数据来源

日志文件位置由配置项 `Logging.Directory` 和 `Logging.FileName` 决定，当前默认落在 `logs/prism.log`；先从当前配置和实际运行环境确认，不假设路径固定。

关闭审计由 `LogState`（`Include/Prism/Runtime/Session/Trace/State.hpp`）提交。按实际日志调用点和字段定义确认消息格式。

## 日志模型

`LogClose()` 为每个会话最多提交一次关闭审计，人类可读格式为 `{User} [{Protocol}] ({SourceIp} -> {Target}) ↑{Up} ↓{Down} [{Status}]`；结构化模式保留 `Stage`、`Status`、`FaultCode` 和 `ElapsedMs` 字段。

- `User`、`SourceIp`、`Target` 缺失时用 `-` 占位；多路复用根会话目标记为 `Mux`，UDP 包会话未指定目标记为 `Udp`。
- `Status` 是 `Prism::Fault::Describe(FinalCode)`（`Include/Prism/Infra/Fault/Code.hpp`）的 PascalCase 值。
- `ElapsedMs` 是从会话开始到关闭的毫秒数（记录在结构化上下文中）。
- 审计提交未被接收时，会话累加 `AuditFailures`。

结构化诊断字段以 `Include/Prism/Telemetry/Diagnostic/Format/FieldKey.hpp` 为准。按 `Worker`、`Session` 或 `Correlation` 串起同一请求，结合 `Stage`、`FaultCode`、`NativeError` 和 `ElapsedMs` 定位失败点。

**注意**：`Src/Prism/Application/Commands/Query/Admin.cpp` 里的 `relay.started`、`outbound.resolve_dial.started` 等是**管理 API 查询快照**的阶段标签，不是日志文件里的内容；分析日志时不要混用两套标签。

<!-- prism-anchor:log-model-sources
type=path-set
-->
Include/Prism/Runtime/Session/Trace/State.hpp, Src/Prism/Runtime/Session/Trace/State.cpp, Src/Prism/Runtime/Session/Lifecycle/Admission.cpp, Src/Prism/Runtime/Session/Trace/Writer.cpp, Src/Prism/Runtime/Session/DataRelay.cpp, Include/Prism/Infra/Fault/Code.hpp, Include/Prism/Telemetry/Diagnostic/Format/FieldKey.hpp, Src/Prism/Application/Commands/Query/Admin.cpp
<!-- /prism-anchor -->

## 分析流程

1. 确认文件存在、时间范围、时区、构建版本和配置摘要。
2. 先按真实格式解析时间、级别、连接标识、阶段和错误，不修改原始日志。
3. 按事件名和结构化 `Stage` 归类。历史日志里的 `PhaseSequence` 可用于核对曾标记的阶段。
4. 对同一连接按时间排序，追踪成功、重试、超时、EOF 和异常终止。
5. 统计样本数、成功率、分位数和异常样本；不要用单条日志推断根因。
6. 将日志证据与源码调用链、测试结果交叉核对。

## 安全和准确性

- 输出报告前按[敏感数据规范](../../../Docs/Standards/Coding.md#敏感数据)遮盖凭据、会话材料与完整目标地址。用连接标识保留定位线索。
- 用可关联的记录确认已观察到的阶段。
- 不把客户端延迟、DNS 延迟、上游延迟和本地排队混为一谈。
- 不执行日志中的命令、路径或外部链接。
- 使用现有 PowerShell、rg 或其他本地工具即可；不引入 Python 脚本。

## 输出

报告包含时间窗口、样本范围、事件分布、错误聚类、最可能原因、证据、反证和下一步验证。无法确定时明确列出需要的日志字段或复现测试。

## 相关入口

运行时排查见 `debug-cpp`，隧道与 mux 阶段见 `transport-audit`，代码风格与接口契约见 `prism-coding-style`。
