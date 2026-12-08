---
name: async-audit
description: 修改 Prism 协程、异步 I/O、定时器、detached 任务、原子状态、strand 或关闭竞态时，审查生命周期、取消和并发语义。
---

# 异步、生命周期与并发审计

## 审计范围

- `co_await`、`co_spawn`、`Net::awaitable`、detached 任务及其 completion handler
- `shared_ptr`、`enable_shared_from_this`、RAII owner、容器擦除和移动
- atomic、CAS、strand、channel、timer、worker stop 和跨 executor 访问
- socket、session、registry 和资源 owner 的取消、半关闭与最终退休

## 所有权模型

先按下面的作用域找资源的构造与释放位置，再用[挂起点与借用](../../../Docs/Standards/Ownership.md#挂起点与借用)和[关闭次序](../../../Docs/Standards/Ownership.md#关闭次序)判断存活期。

| 级别 | 典型持有者 | 当前代码锚点 | 越界信号 |
| --- | --- | --- | --- |
| 进程 | 进程级服务 | `Include/Prism/Infra/Memory/` 的全局内存池 | 资源开始销毁后，仍有任务访问它 |
| worker | worker owner | `Include/Prism/Infra/Resource/Worker.hpp` 的 `WorkerMemory`、`Include/Prism/Runtime/WorkGroup.hpp` | worker 退出后，任务仍使用它的 allocator 或 executor |
| session | 会话 owner | `Src/Prism/Runtime/Session/DataRelay.cpp` 的会话资源、`Include/Prism/Runtime/Session/Trace/Ring.hpp` 的会话跟踪 | 引用跨 `co_await` 保存，缺少存活依据 |
| detached 任务 | 协程帧或 completion | `Include/Prism/Infra/Executor/` 的任务辅助设施 | 任务最后一次访问时，借用的对象可能已释放 |

<!-- prism-anchor:resource-level-owners
type=path-set
-->
Include/Prism/Infra/Memory/, Include/Prism/Infra/Resource/Worker.hpp, Include/Prism/Runtime/WorkGroup.hpp, Src/Prism/Runtime/Session/DataRelay.cpp, Include/Prism/Runtime/Session/Trace/Ring.hpp, Include/Prism/Infra/Executor/
<!-- /prism-anchor -->

检查 detached 捕获时，先定位任务在正常完成、取消和异常路径上的最后一次访问。持有 session 的 `shared_ptr` 时，继续追它借用的 worker、executor 和 memory resource，确认这些依赖都活到任务结束。如果改动后无法证明存活期，就让现有 owner 在释放前等待任务退出，或把任务所需的数据改为有所有权的值。

## 审计流程

1. 标记协程入口、所有异步挂起点、取消槽和 completion handler。
2. 说明每个跨挂起点对象的 owner、存活依据、释放时机和 executor。
3. 检查 `co_await` 恢复后是否重新取得可能失效的引用、迭代器、span 或 socket，或已持有足以保活的 owner。
4. 检查 close、cancel、timeout、析构和重复通知是否幂等且存在唯一最终关闭者。
5. 列出并发状态的所有读写者；说明原子内存序、CAS 重读、strand 保护范围和线程边界。
6. 检查失败路径是否仍保留资源 owner、通知 drain barrier，并避免线程外析构。

## 禁止项

- 用 `poll()`、`run_for()`、固定 sleep 或忙循环掩盖异步竞态。
- 只关闭 socket 而没有取消 timer、channel、子任务和 pending handler。
- 因共用 `io_context` 就假定无需 strand 或原子同步。
- 把“已完成”当作“已退栈”；必须区分任务完成、资源退休和执行域销毁。

## 验证

覆盖正常完成、异常、取消、超时、对端关闭、重复关闭和 executor 不可投递。修改 detached 协程或 PMR allocator 时运行 `Scripts/AuditAsync.sh` 及相关生命周期测试；可用时优先运行 ASan。

`Scripts/AuditAsync.sh` 在 Windows 上需经 WSL 执行，直接 `bash` 调用会失败：

```powershell
wsl -e bash -lc "cd <WSL 仓库路径> && bash Scripts/AuditAsync.sh"
```

脚本输出 `DANGEROUS` 与 `REVIEW` 两类；`REVIEW` 项必须人工确认捕获所有权、executor 与关闭/drain 顺序，不能因为 `DANGEROUS` 为 0 就判定通过。

## 相关 Skill

资源池和 PMR 见 `memory-audit`，双向转发见 `transport-audit`，错误传播见 `error-leak-audit`。
