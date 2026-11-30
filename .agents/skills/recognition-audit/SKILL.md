---
name: recognition-audit
description: 修改协议识别、preread、TLS ClientHello/ServerHello、ALPN、SNI、ECH、回落或 scheme 执行时，审查识别正确性、握手兼容性和数据保全。
---

# 协议识别与 TLS 审计

## 当前入口

识别流程位于 `Include/Prism/Runtime/Recognition/`、`Src/Prism/Runtime/Recognition/` 和 `Src/Prism/Runtime/Session/Recognition/`。入口探测、TLS record/ClientHello 分析、admission、typed protocol/carrier binding 和回落由不同 owner 负责；先读取真实入口和 preread 所有权。

## 混合试探（MixedTrial）

候选协议难以一次判定时，当前实现走 `MixedTrial` 路径，由 `MixedTrialMode` 串行协调结构检查、认证试探、候选决策和提交清理：

- `MixedTrialPlan` / `MixedTrialModel` — 计划与中间模型。
- `MixedTrialAttempt` — 单个候选的试探尝试。
- `MixedTrialDecision` — 只负责候选集合收敛、优先级决策和结果字段归一化。
- `MixedTrialCleanup` — 统一处理控制终态、replay 结果和 commit 后的 transport 所有权。

<!-- prism-anchor:mixed-trial-components
type=symbol-set
source=Include/Prism/Runtime/Recognition/MixedTrialMode.hpp, Include/Prism/Runtime/Recognition/MixedTrialPlan.hpp, Include/Prism/Runtime/Recognition/MixedTrialModel.hpp, Include/Prism/Runtime/Recognition/MixedTrialAttempt.hpp, Include/Prism/Runtime/Recognition/MixedTrialDecision.hpp, Include/Prism/Runtime/Recognition/MixedTrialCleanup.hpp
-->
MixedTrialMode, MixedTrialPlan, MixedTrialModel, MixedTrialAttempt, MixedTrialDecision, MixedTrialCleanup
<!-- /prism-anchor -->

<!-- prism-anchor:recognition-owners
type=path-set
-->
Include/Prism/Runtime/Recognition/, Src/Prism/Runtime/Recognition/, Src/Prism/Runtime/Session/Recognition/
<!-- /prism-anchor -->

审计要点：

1. 探测状态区分 `Ready`、`NeedMore`、`Complete`；处于 `NeedMore` 时必须继续等待输入，不得丢弃已预读数据或提前回落。
2. 试探是串行的，不应出现多个候选同时占用同一预读缓冲的竞态。
3. deadline 生效路径必须取消底层等待，而不是等超时自然返回。
4. commit 后返回的 transport 与入站 transport 按别名关系只清理一次，检查是否可能双重释放或提前释放。
5. 试探失败的错误必须能区分"候选不匹配"与"传输故障"，否则会把真实故障吞成回落。

## 审计流程

1. 记录每个检测入口、最短输入、最多预读量、可能的误判和未知结果。
2. 检查 preread 是否完整交给后续握手，未消费数据不会丢失、重复或跨 owner 失效。
3. 走混合试探时，按上节的 MixedTrial 要点逐条核对。
4. 核对 TLS record、handshake、extension、key share、ALPN 和 SNI 的长度与边界。
5. 检查客户端、服务端和回落路径的角色语义，不混用 ALPN/SNI 要求。
6. 检查 ECH、TLS 伪装、scheme 失败和未知协议的状态转换、缓冲区和关闭顺序。
7. 检查识别失败不会绕过认证、错误拨号、开放转发或回显内部实现与密钥材料。

## 约束

- 检测结果不是认证结果，handler 仍必须完成认证和输入校验。
- 回落必须是显式设计，不是所有认证失败的默认动作。
- 不固定要求某个浏览器指纹、扩展顺序或后量子 key share 长度；以当前源码、库定义和规范为准。
- 不用固定响应长度或伪造 Web 服务替代协议兼容性证明。

## 验证

覆盖每种已支持协议、未知首包、最短/截断输入、TLS 内协议、错误 SNI、ALPN 不匹配、ECH 失败、scheme 失败、认证失败和 preread 重放；混合试探路径另需覆盖 `NeedMore` 继续探测、deadline 取消、候选收敛和 commit 后 transport 所有权。兼容性结论应与抓包、TLS 测试或互操作结果交叉验证。

## 相关 Skill

协议接入见 `protocol-handler`，密码学与认证重放见 `crypto-audit`，敏感输出见 `error-leak-audit`，代码风格与接口契约见 `prism-coding-style`。
