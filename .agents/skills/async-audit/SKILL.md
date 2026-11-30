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

资源按"能被谁持有"分为四级。这套分级是**本技能内部的判定工具**，不是仓库规范；所有权、取消、半关闭和最终关闭者的权威定义在 `Docs/Prism/Ownership.md`。

| 级别 | 典型持有者 | 当前代码锚点 | 越界信号 |
| --- | --- | --- | --- |
| **L1** | 进程 | `Include/Prism/Foundation/Memory/` 的全局内存池、进程级服务 | 生命周期短于进程本身 |
| **L2** | 单个 worker | `Include/Prism/Resource/WorkerResources.hpp` 的 `WorkerMemoryResourceService`、`Include/Prism/Runtime/WorkerGroup.hpp` | 被 detached 任务长期持有 |
| **L3** | 单个 session | `Src/Prism/Runtime/Session/DataPlane/` 的会话资源、`Include/Prism/Runtime/Session/Trace/Ring.hpp` 的 session owner | 跨 `co_await` 被裸引用 |
| **L4** | detached 任务自身 | `Include/Prism/Foundation/Executor/` 的任务辅助设施 | 捕获了 L3 引用、裸指针、span、迭代器或 allocator |

<!-- prism-anchor:resource-level-owners
type=path-set
-->
Include/Prism/Foundation/Memory/, Include/Prism/Resource/WorkerResources.hpp, Include/Prism/Runtime/WorkerGroup.hpp, Src/Prism/Runtime/Session/DataPlane/, Include/Prism/Runtime/Session/Trace/Ring.hpp, Include/Prism/Foundation/Executor/
<!-- /prism-anchor -->

判定规则：

- L3 对象被 detached 任务捕获即违反 L4 约束：要么把该 owner 提级到 L2/L1，要么不捕获。
- 提级必须覆盖整条依赖链，否则链上仍存在寿命短于任务的对象。
- 一个对象被多处引用时，按其中最低级别对待。
- 锚点只是定位线索，判定依据始终是对象的真实构造点和 owner，不是目录名。

## 审计流程

1. 标记协程入口、所有异步挂起点、取消槽和 completion handler。
2. 说明每个跨挂起点对象的 owner、存活依据、释放时机和 executor。
3. 检查 `co_await` 恢复后是否重新取得可能失效的引用、迭代器、span 或 socket。
4. 检查 close、cancel、timeout、析构和重复通知是否幂等且存在唯一最终关闭者。
5. 列出并发状态的所有读写者；说明原子内存序、CAS 重读、strand 保护范围和线程边界。
6. 检查失败路径是否仍保留资源 owner、通知 drain barrier，并避免线程外析构。

## 禁止项

- 用 `poll()`、`run_for()`、固定 sleep 或忙循环掩盖异步竞态。
- 只关闭 socket 而没有取消 timer、channel、子任务和 pending handler。
- 因共用 `io_context` 就假定无需 strand 或原子同步。
- 把“已完成”当作“已退栈”；必须区分任务完成、资源退休和执行域销毁。

## 验证

覆盖正常完成、异常、取消、超时、对端关闭、重复关闭和 executor 不可投递。修改 detached 协程或 PMR allocator 时运行 `Scripts/AuditDetached.sh` 及相关生命周期测试；可用时优先运行 ASan。

`Scripts/AuditDetached.sh` 在 Windows 上需经 WSL 执行，直接 `bash` 调用会失败：

```powershell
wsl -e bash -lc "cd <WSL 仓库路径> && bash Scripts/AuditDetached.sh"
```

脚本输出 `DANGEROUS` 与 `REVIEW` 两类；`REVIEW` 项必须人工确认捕获所有权、executor 与关闭/drain 顺序，不能因为 `DANGEROUS` 为 0 就判定通过。

## 相关 Skill

资源池和 PMR 细节见 `memory-audit`，双向转发见 `transport-audit`，错误传播见 `error-leak-audit`，所有权分级与载体链借用见 `Docs/Prism/Ownership.md`。
