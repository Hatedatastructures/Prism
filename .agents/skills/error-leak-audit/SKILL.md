---
name: error-leak-audit
description: 修改 Prism 错误映射、错误响应、日志或部署输出，需要确认错误链完整、错误不被吞掉且凭据不外泄时使用。
---

# 错误链与信息泄漏审计

## 错误边界

- 网络和协议热路径优先使用 `Prism::Fault::Code` 或 `std::expected`，不用异常控制正常流。
- 启动配置、依赖初始化和不可恢复故障可以通过 `Prism::Exception::Deviant` 派生层次传播。
- detached 任务必须有明确的 completion/error 处理和最终 owner，不能静默丢异常。

结构化诊断是错误的主要载体：`Prism::Diagnose::Fields` 提供 Worker、Session、Correlation、Protocol、Route、Stream、Carrier、Sni、Alpn、TlsVersion、Stage、Status、FaultCode、NativeError 等字段（词表见 `Include/Prism/Foundation/Utility/Diagnose/FieldKey.hpp`），审计行由 `Prism::Diagnose::Audit` 写出。凭据进入这些字段就等同于进入日志。

<!-- prism-anchor:diagnose-field-vocabulary
type=literal-list
source=Include/Prism/Foundation/Utility/Diagnose/FieldKey.hpp
extract=field-key-names
-->
Worker, Session, Correlation, Process, Generation, Task, Operation, Protocol, Route, Stream, Carrier, Sni, Alpn, TlsVersion, Stage, Status, FaultCode, NativeError, ElapsedMs
<!-- /prism-anchor -->

## 审计流程

1. 从底层错误源追踪到 API、协程边界、`Diagnose::Audit` 审计行、客户端响应和管理操作结果。
2. 检查错误转换是否保留原因，不能把不同失败合并成成功或泛化错误。
3. 检查 `co_spawn` completion、异常捕获、取消、`operation_aborted` 和重复关闭。
4. 检查成功、失败、认证拒绝、超时、异常和 debug 级别的日志与响应路径。
5. 按 `Docs/Prism/CodingStyle.md` 的"敏感数据"一节搜索凭据、会话材料、目标地址、内部路径和异常栈的暴露面。
6. 检查脱敏后是否仍保留足够的连接身份用于诊断。

## 约束

- 不用吞异常、自动重试或统一错误响应替代明确策略；必须说明次数、边界和最终结果。
- 不把客户端协议错误、上游网络错误和内部 invariant 混为同一结果。
- 配置示例、测试 fixture、benchmark 输出和报告也属于泄漏面。

## 验证

覆盖成功、格式错误、认证失败、超时、取消、上游失败、部分 I/O 和重复关闭。报告列出错误源、转换点、观察者、泄漏面、脱敏方案和未覆盖路径。

## 相关 Skill

认证和重放见 `crypto-audit`，配置见 `map-config`，TLS 字段见 `recognition-audit`，隧道关闭见 `transport-audit`，代码风格与接口契约见 `prism-coding-style`。
