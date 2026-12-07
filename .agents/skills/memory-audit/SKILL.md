---
name: memory-audit
description: 修改 Prism PMR 容器、memory resource、对象分配、连接池、缓冲池或异步资源生命周期时使用。审查内存来源、释放顺序、跨协程使用安全，以及池的归还、容量和驱逐边界。
---

# 内存与资源池审计

按[资源与 PMR](../../../Docs/Standards/Ownership.md#资源与-pmr)核对 allocator 来源和释放次序，沿[挂起点与借用](../../../Docs/Standards/Ownership.md#挂起点与借用)核对异步使用期。

## 审计对象

| 对象 | 当前实现位置 | 生命周期归属 |
| --- | --- | --- |
| 进程级内存池 | `Include/Prism/Infra/Memory/` | 覆盖进程全程 |
| FrameArena | `Include/Prism/Infra/Memory/Pointer.hpp` 的 `FrameArena` | 随帧作用域结束 |
| 回收型内存入口 | `Include/Prism/Infra/Memory/Pool/Idle.hpp` | 对象自行回收后归还 |
| worker 资源 | `Include/Prism/Infra/Resource/Worker.hpp` 的 `WorkerMemory` | 随 worker 结束 |
| session 资源 | 协议侧 `SessionResource`（如 `Include/Prism/Protocols/Transport/Mux/Smux/Smux.hpp`） | 随 session 退休 |
| DNS 连接池 | `Include/Prism/Network/Dns/Upstream/ConnPool.hpp` | 出站连接可复用 |
| 缓冲池 | `Src/Prism/Network/Transport/Relay/BufferPool.cpp` | 字节块复用 |

**池不是一种东西。** 连接池管理可复用的出站连接，缓冲池管理字节块，回收型入口管理可回收对象。三者的归还条件、失效语义和容量策略不同，不要套用同一套检查项。

<!-- prism-anchor:memory-pool-owners
type=path-set
-->
Include/Prism/Infra/Memory/, Include/Prism/Infra/Memory/Pointer.hpp, Include/Prism/Infra/Memory/Pool/Idle.hpp, Include/Prism/Infra/Resource/Worker.hpp, Include/Prism/Protocols/Transport/Mux/Smux/Smux.hpp, Include/Prism/Network/Dns/Upstream/ConnPool.hpp, Src/Prism/Network/Transport/Relay/BufferPool.cpp
<!-- /prism-anchor -->

## 审计步骤

1. 找出容器、字符串、allocator 和 memory resource 的实际类型与来源。审计以构造点为准，Prism 在启动阶段启用全局内存池，但具体容器仍可能显式绑定 frame arena、worker 或 session resource，不能假定所有 PMR 对象来自同一个 resource。
2. 画出 resource 的所有者和使用期，确认它覆盖所有同步和异步使用。
3. 检查 copy、move、swap、rehash、reserve 和析构时的 allocator 语义；PMR 容器移动到不同 resource 后不得继续假设 allocator 不变。
4. 检查 `span`、`string_view`、迭代器和裸指针是否跨越 resource 或对象生命周期。
5. 检查分配失败、取消、异常、worker stop 和 session close 的释放路径；frame arena 不得在协程恢复前释放。
6. 对池化资源，检查创建、借出、使用、归还、失效和销毁的完整路径，以及成功、错误、取消、异常、超时、移动和重复关闭是否都会归还或销毁。
7. 检查池的 executor、线程归属、统计计数、健康检查窗口和关闭时序。
8. 只在有性能证据时讨论 reserve、池大小和热路径分配；不凭经验改池策略。

## 越界信号

- detached 协程借用的容器可能先销毁，或容器仍活着但其 session/worker memory resource 可能先销毁。
- 释放顺序反转导致 allocator、socket 或日志上下文悬空。
- 为修复分配问题引入线程不安全的全局缓存。
- 用阻塞锁或同步健康检查阻塞事件循环。
- 把"所有路径必须归还"套用到已经失效、应销毁而不是复用的连接。

## 不做的假设

- 不要求不存在的池具备 RAII checkout API。
- 不凭经验添加容量和 timeout 数字；必须引用配置、测试或测量。
- 不假定所有模块都存在通用 checkout/checkin 连接池；`ConnPool` 当前只在 DNS 网络代码中。

## 验证

修改 allocator、内存池配置、缓冲池或连接池后，运行对应的内存及生命周期测试，并按[异步审计的验证步骤](../async-audit/SKILL.md#验证)运行 detached 检查。报告说明 resource 来源、最后一次访问与释放位置，以及取消和异常路径。

## 相关入口

协程资源和跨线程访问见 `async-audit`。代码风格与接口契约见 `prism-coding-style`。
