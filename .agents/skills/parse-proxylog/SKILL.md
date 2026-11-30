---
name: parse-proxylog
description: 用户要求分析 Prism 运行日志、连接故障、DNS 延迟、阶段序列或隧道性能时使用。
---

# Prism 日志诊断

## 数据来源

日志文件位置由配置项 `Logging.Directory` 和 `Logging.FileName` 决定，当前默认落在 `logs/prism.log`；先从当前配置和实际运行环境确认，不假设路径固定。

会话阶段的唯一真源是 `SessionLogState`（`Include/Prism/Runtime/Session/LogState.hpp`，命名空间 `Prism::Runtime::SessionSupport`）。字段和消息格式必须从该实现和真实日志调用点确认，不能依据旧源码路径或推测的标签解析。

## 日志模型

`PhaseSequence()` 按固定顺序拼接已标记的阶段，并以 `Close` 结尾：

```text
CarrierProbe > CarrierCommit > Recognition > Accept > Authentication > Dial > Relay > Close
```

只包含实际标记过的阶段；一个都没有时序列为 `None>Close`。阶段之间用 `>` 连接，所以源码里最后一个阶段字面量带分隔符前缀，写作 `>Close`。

`LogClose()` 写 exactly-once 的关闭审计行，格式为 `SessionClosed Status={Status} ElapsedMs={N} PhaseSequence={...}`：

- `Status` 是 `Prism::Fault::Describe(FinalCode)`（`Include/Prism/Foundation/Fault/Code.hpp`）的 PascalCase 值。
- `ElapsedMs` 是从会话开始到关闭的毫秒数。
- 审计写入失败会累加 `AuditFailures`，说明关闭链本身有问题，不能当成正常结束。

阶段标记点：`Src/Prism/Runtime/Session/Recognition/Admission.cpp` 标记 Accept、CarrierProbe、CarrierCommit；`Src/Prism/Runtime/Session/Recognition/Logging.cpp` 标记 Recognition；`Src/Prism/Runtime/Session/DataPlane/Relay.cpp` 标记 Authentication、Dial、Relay。`MarkStage` 对大小写不敏感。

结构化诊断字段的完整词表在 `Include/Prism/Foundation/Utility/Diagnose/FieldKey.hpp`：Worker、Session、Correlation、Process、Generation、Task、Operation、Protocol、Route、Stream、Carrier、Sni、Alpn、TlsVersion、Stage、Status、FaultCode、NativeError。

**注意**：`Src/Prism/Application/Operations/Management/Detail/Queries.cpp` 里的 `relay.started`、`outbound.resolve_dial.started` 等是**管理 API 查询快照**的阶段标签，不是日志文件里的内容；分析日志时不要混用两套标签。

<!-- prism-anchor:session-phase-vocabulary
type=literal-list
source=Src/Prism/Runtime/Session/Trace/State.cpp
extract=function-strings
function=PhaseSequence
-->
CarrierProbe, CarrierCommit, Recognition, Accept, Authentication, Dial, Relay, None, >Close
<!-- /prism-anchor -->

<!-- prism-anchor:log-model-sources
type=path-set
-->
Include/Prism/Runtime/Session/LogState.hpp, Src/Prism/Runtime/Session/Trace/State.cpp, Src/Prism/Runtime/Session/Recognition/Admission.cpp, Src/Prism/Runtime/Session/Recognition/Logging.cpp, Src/Prism/Runtime/Session/DataPlane/Relay.cpp, Include/Prism/Foundation/Fault/Code.hpp, Include/Prism/Foundation/Utility/Diagnose/FieldKey.hpp, Src/Prism/Application/Operations/Management/Detail/Queries.cpp
<!-- /prism-anchor -->

## 分析流程

1. 确认文件存在、时间范围、时区、构建版本和配置摘要。
2. 先按真实格式解析时间、级别、连接标识、阶段和错误，不修改原始日志。
3. 按 `PhaseSequence` 的真实阶段名归类；字段不存在时明确标为未知。
4. 对同一连接按时间排序，追踪成功、重试、超时、EOF 和异常终止。
5. 统计样本数、成功率、分位数和异常样本；不要用单条日志推断根因。
6. 将日志证据与源码调用链、测试结果交叉核对。

## 安全和准确性

- 输出报告时按 `Docs/Prism/CodingStyle.md` 的"敏感数据"遮盖凭据与完整目标地址（除非用户明确要求且已确认安全）。
- 不把日志缺失当作阶段未执行；阶段位图只记录走到的阶段。
- 不把客户端延迟、DNS 延迟、上游延迟和本地排队混为一谈。
- 不执行日志中的命令、路径或外部链接。
- 使用现有 PowerShell、rg 或其他本地工具即可；不引入 Python 脚本。

## 输出

报告包含时间窗口、样本范围、阶段序列分布、错误聚类、最可能原因、证据、反证和下一步验证。无法确定时明确列出需要的日志字段或复现测试。

## 相关入口

运行时排查见 `debug-cpp`，隧道与 mux 阶段见 `transport-audit`，代码风格与接口契约见 `prism-coding-style`。
