---
name: test-workflow
description: 为 Prism 编写、修改或审查 GoogleTest、异步生命周期和集成测试时，使用当前测试结构、CMake helper 和验收边界。
---

# Prism 测试工作流

## 当前结构

- 目录归属、构建与运行方式见 `Docs/Testing.md`。仓库测试位于 `Test/Prism/`，实验测试位于 `Test/Experiments/`，共享设施位于 `Test/TestSupport/`。
- 普通测试使用 `AddPrismTest(source_file [target_name])`，实验测试使用 `AddExperimentTest(source_file [target_name])`。
- 测试 helper 定义在 `Test/CMakeLists.txt`；测试目标必须链接当前 `PrismTestSupport` target。

<!-- prism-anchor:test-helper-contract
type=symbol-set
source=Test/CMakeLists.txt
-->
AddPrismTest, AddExperimentTest, PrismTestSupport
<!-- /prism-anchor -->

<!-- prism-anchor:test-tree
type=path-set
-->
Test/Prism/, Test/Experiments/, Test/TestSupport/, Test/CMakeLists.txt
<!-- /prism-anchor -->

## 编写流程

1. 先读生产入口和现有 fixture，不复制历史接口。
2. 选择最低能证明行为的测试层：单元、真实装配、互操作、性能或压力。
3. 先写可观察断言，再补齐输入截断、格式错误、认证失败、超时、取消、EOF、上游错误和重复关闭。
4. 异步测试使用 `Net::co_spawn` 和完整 `ioc.run()`；completion 必须记录异常并停止事件循环。
5. 测试结束前等待任务、半关闭和资源 retire；socket、timer、channel、进程和临时文件必须清理。
6. 新文件加入正确目录和 CMake target；目标名使用 PascalCase。

## 审查重点

- 是否真正经过 listener、认证、stream/datagram、outbound 和关闭链，而非只测 codec/factory。
- 是否因未等待 completion、吞掉异常或错误驱动事件循环而假通过。
- 是否只断言日志或实现细节，而没有断言稳定的输入、输出、错误和资源终态。
- 是否使用任意覆盖率数字代替缺失场景分析；项目没有固定覆盖率门槛。
- 是否留下测试进程、socket、timer、线程、PMR resource 或未受管临时文件。

## 验证

构建后优先运行目标测试或 `ctest --test-dir build -R <pattern> --output-on-failure`。区分单元、focused、全量、互操作、压力和性能结果；构建或运行需要用户授权时不得自行执行。

## 相关 Skill

异步时序见 `async-audit`，协议行为见 `protocol-handler`，资源池见 `memory-audit`，代码风格与接口契约见 `prism-coding-style`。
