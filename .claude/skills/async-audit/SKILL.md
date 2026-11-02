---
name: async-audit
description: 修改 Prism 协程、异步 I/O、定时器、detached 任务、原子状态、strand 或关闭竞态时，审查生命周期、取消和并发语义。
---

# 异步、生命周期与并发审计

## 审计范围

- `co_await`、`co_spawn`、`net::awaitable`、detached 任务及其 completion handler
- `shared_ptr`、`enable_shared_from_this`、RAII owner、容器擦除和移动
- atomic、CAS、strand、channel、timer、worker stop 和跨 executor 访问
- socket、session、registry 和资源 owner 的取消、半关闭与最终退休

## 所有权模型

- L1 资源可由进程和 worker 使用，但必须覆盖其依赖者的完整生命周期。
- L2 资源只属于单个 worker，不能被 detached 任务长期保存。
- L3 资源只属于 session；任何异步挂起都必须持有真实的 session/resource owner。
- L4 detached 任务只能保存独立 owner，不能保存 L3 引用、裸指针、span、迭代器或 allocator。

## 审计流程

1. 标记协程入口、所有异步挂起点、取消槽和 completion handler。
2. 说明每个跨挂起点对象的 owner、存活依据、释放时机和 executor。
3. 检查 `co_await` 恢复后是否重新取得可能失效的引用、迭代器、span 或 socket。
4. 检查 close、cancel、timeout、析构和重复通知是否幂等且存在唯一最终关闭者。
5. 列出并发状态的所有读写者；说明原子内存序、CAS 重读、strand 保护范围和线程边界。
6. 检查失败路径是否仍保留资源 owner、通知 drain barrier，并避免线程外析构。

## 禁止项

- 用 `poll()`、`run_for()`、固定 sleep 或忙循环掩盖异步竞态。
- 在协程热路径使用阻塞 I/O、同步 DNS、线程睡眠或 `std::mutex`。
- 只关闭 socket 而没有取消 timer、channel、子任务和 pending handler。
- 因共用 `io_context` 就假定无需 strand 或原子同步。
- 把“已完成”当作“已退栈”；必须区分任务完成、资源退休和执行域销毁。

## 验证

覆盖正常完成、异常、取消、超时、对端关闭、重复关闭和 executor 不可投递。修改 detached 协程或 PMR allocator 时运行 `Scripts/AuditDetached.sh` 及相关生命周期测试；可用时优先运行 ASan。

## 相关 Skill

资源池和 PMR 细节见 `audit-memory` 与 `pool-audit`，双向转发见 `tunnel-audit`，错误传播见 `error-leak-audit`。
