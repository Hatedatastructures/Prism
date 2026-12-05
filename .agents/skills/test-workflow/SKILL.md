---
name: test-workflow
description: 为 Prism 编写、修改或审查 GoogleTest、异步生命周期和集成测试时，使用当前测试结构、CMake helper 和验收边界。
---

# Prism 测试工作流

## 当前结构

- 目录归属、构建与运行方式见 [构建与测试](../../../Docs/Testing.md)。功能和真实装配测试按 `Test/Prism/` 下的模块登记。组件微基准在 `Test/Prism/Benchmark/`，吞吐与延迟用例在 `Test/Performance/`，负载和恢复用例在 `Test/Stress/`。端到端编排与 Go 夹具位于 `Test/Harness/`，共享 C++ 设施位于 `Test/TestSupport/`，实验测试位于 `Test/Experiments/`。
- 普通测试使用 `AddPrismTest(source_file [target_name])`，实验测试使用 `AddExperimentTest(source_file [target_name])`。
- 测试 helper 定义在 `Test/CMakeLists.txt`；测试目标必须链接当前 `PrismTestSupport` target。

<!-- prism-anchor:test-helper-contract
type=symbol-set
source=Test/CMakeLists.txt
-->
AddPrismTest, AddPrismBenchmarkTest, AddPrismPerfTest, AddPrismStressTest, AddExperimentTest, PrismTestSupport
<!-- /prism-anchor -->

<!-- prism-anchor:test-tree
type=path-set
-->
Test/Prism/, Test/Prism/Benchmark/, Test/Performance/, Test/Stress/, Test/Harness/, Test/Experiments/, Test/TestSupport/, Test/CMakeLists.txt
<!-- /prism-anchor -->

## 编写流程

1. 先读生产入口和现有 fixture，不复制历史接口。
2. 选择最低能证明行为的测试层：单元、真实装配、互操作、性能或压力。
3. 先写可观察断言，再补齐输入截断、格式错误、认证失败、超时、取消、EOF、上游错误和重复关闭。
4. 异步测试使用 `Net::co_spawn` 和完整 `ioc.run()`。completion 记录异常，事件循环驱动本次任务和收尾回执完成。
5. 测试结束前等待任务、半关闭和资源 retire；socket、timer、channel、进程和临时文件必须清理。
6. 新文件加入对应目录和 CMake target，目标名使用 PascalCase。把测试正文放在 `.cpp`，共享头只存共用设施。逐项核对[测试代码风格](../../../Docs/Standards/Coding.md#测试代码风格)的命名、尾随返回类型、参数和行数限制。

## 审查重点

- 是否真正经过 listener、认证、stream/datagram、outbound 和关闭链，而非只测 codec/factory。
- 是否因未等待 completion、吞掉异常或错误驱动事件循环而假通过。
- 是否只断言日志或实现细节，而没有断言稳定的输入、输出、错误和资源终态。
- 是否使用任意覆盖率数字代替缺失场景分析；项目没有固定覆盖率门槛。
- 是否留下测试进程、socket、timer、线程、PMR resource 或未受管临时文件。

## 验证

用 `node Scripts/CheckStyle.mjs --scope <测试目录>` 检查修改的测试目录。构建对应目标后，先用 `ctest --test-dir build -N -R '<筛选式>'` 核对命中范围，再按[构建与测试](../../../Docs/Testing.md)的命令运行。按[验证与证据](../../../Docs/Standards/Execute.md#验证与证据)分别记录聚焦、全量、互操作、压力和性能结果。

## 相关 Skill

异步时序见 `async-audit`，协议行为见 `protocol-handler`，资源池见 `memory-audit`，代码风格与接口契约见 `prism-coding-style`。
