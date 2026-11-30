# Prism M0/M1 复核与当前结果（2026-11-06）

本报告记录当前分支上的 M0/M1 实施、最终二进制和三轮 native workload 原始结果。M1 的 G1、G2、G3 没有全部通过，因此本报告不宣称第一里程碑完成，也没有进入 M2–M6。

## 工作树与构建身份

- 仓库：`I:\code\Prism`
- 分支：`codex/prism-header-boundaries`
- HEAD：`df06b61cad0ceb442f214cb71247b2e2b12c0bf6`
- 本轮开始前已有大量脏改动；没有执行 reset、checkout、commit、push 或 worktree 操作。
- 最终构建：现有 `build\`，MinGW Makefiles，Release，`PRISM_ENABLE_ASAN=OFF`、benchmark/coverage 关闭，`-j 32`，外层使用 `Scripts\InvokePrismGuarded.ps1` 的单 logical-core 等效保护。
- 最终 Prism：`build\Src\Prism.exe`，SHA-256 `A79AB8A54195695432B75CE0AE905B51BD6CB4483C10385744A528C91F486200`。
- native 客户端：`build\NativeLoopbackM0-20244eea.exe`，SHA-256 `07A7A8353349E0CB22DEC69DEBE2FD3191AE66CAEB5B9E882D32DEF46EBC89F3`。
- mihomo：`H:\Tools\Mihomo\1.19.32\mihomo.exe`，SHA-256 `04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314`。
- 硬件：13th Gen Intel Core i9-13900K，24 physical/32 logical processors，约 63.7 GiB 可见物理内存，Windows 11 10.0.26300。
- native 运行期间脚本记录到一个预先存在的 `verge-mihomo.exe`（PID 20620）；它不是本轮启动，按用户要求保留，没有按名称终止。

所有最终轮次的完整命令、配置哈希、源码快照、二进制哈希、代理/client/target PID、CPU 时间、private-byte 样本和原始 stdout/stderr 都保留在对应目录：

- VLESS：[`NativeVless-20261106-020552-14e7729d`](NativeVless-20261106-020552-14e7729d-environment.json)
- VLESS：[`NativeVless-20261106-020748-7f1206a6`](NativeVless-20261106-020748-7f1206a6-environment.json)
- VLESS：[`NativeVless-20261106-020956-84d596d1`](NativeVless-20261106-020956-84d596d1-environment.json)
- SOCKS5：[`NativeM0Before-20261106-020634-ca398987`](NativeM0Before-20261106-020634-ca398987/summary.json)
- SOCKS5：[`NativeM0Before-20261106-020832-c31fd874`](NativeM0Before-20261106-020832-c31fd874/summary.json)
- SOCKS5：[`NativeM0Before-20261106-021038-102c8bbc`](NativeM0Before-20261106-021038-102c8bbc/summary.json)

## 代码交付

当前新数据面骨架和本轮修复位于：

- [`I:\code\Prism\Include\Prism\Transport\IByteStream.hpp`](../../Include/Prism/Transport/IByteStream.hpp)
- [`I:\code\Prism\Include\Prism\Transport\ConnectionLifetime.hpp`](../../Include/Prism/Transport/ConnectionLifetime.hpp)
- [`I:\code\Prism\Include\Prism\Transport\BufferPool.hpp`](../../Include/Prism/Transport/BufferPool.hpp)
- [`I:\code\Prism\Include\Prism\Transport\RelayLane.hpp`](../../Include/Prism/Transport/RelayLane.hpp)
- [`I:\code\Prism\Include\Prism\Transport\TcpStream.hpp`](../../Include/Prism/Transport/TcpStream.hpp)
- [`I:\code\Prism\Src\Prism\Transport\ConnectionLifetime.cpp`](../../Src/Prism/Transport/ConnectionLifetime.cpp)
- [`I:\code\Prism\Src\Prism\Transport\RelayLane.cpp`](../../Src/Prism/Transport/RelayLane.cpp)
- [`I:\code\Prism\Src\Prism\Transport\TcpStream.cpp`](../../Src/Prism/Transport/TcpStream.cpp)
- [`I:\code\Prism\Src\Prism\Net\Relay.cpp`](../../Src/Prism/Net/Relay.cpp)

本轮保留的实现范围：

- `RelaySession::Open -> PrepareStream -> CommitStream -> TcpStream -> RelayLane` 已接入 SOCKS5、VLESS 明文生产 bulk 路径；诊断轮曾确认 VLESS 每个方向均进入 `lane-end`，没有 fallback/open/commit 失败。
- `RunByteRelay` 在双端均未提交时正确释放未提交预约并返回旧 Pump fallback；只有单端已提交时才关闭两端并保留失败，避免可选 fast path 失败直接把连接误报为终止。
- `ConnectionLifetime::QueueWake` 和 `RelayLane::QueueCompletion` 在 `post` 分配失败时尝试同 executor 的 `dispatch`，最后直接完成等待者，避免最后一个 guard 退出后 drain/completion 永久悬挂。
- POSIX `TcpStreamRetirement::Close` 在 `close()` 报错后隔离未知句柄状态，不重复关闭可能已经复用的 descriptor，也不把未知状态报告为成功。
- TCP 读探测在 `would_block` 后暂时停用；只有异步读交付完整 buffer 才恢复 immediate probe，减少源端尚未供给数据时的失败系统调用。
- direct TcpStream bulk 入口使用模板化的取消检查分支。RelayLane 每轮在同一 worker 检查 `ConnectionLifetime`，随后直接使用已绑定 cancellation slot 的异步 socket operation；公共 `IByteStream` 方法仍保留完整取消检查，非 TcpStream 实现继续使用公共接口。

本轮没有删除 Transmission、Writer、Encrypted、44 个派生层或旧 CMake target；这些属于 M6，当前不能声称已删除或完成全协议迁移。

## 资源边界验证

最终格式化源码重新构建后，以下 CTest 正则一次串行执行通过：

```
ctest --test-dir build -R "StreamRelayTransfer\\.|RelaySocketSession\\.|StreamRelayBufferPressure\\.|StreamRelayCancellation\\.|RelayTransferTerminal\\.|ByteStreamResource\\." --output-on-failure -j 1 --timeout 60
```

结果：49/49 passed，real socket/resource tests，约 3.66 s。覆盖内容包括：

- 真实 socket 的 direct transfer、预读/sticky terminal、半关闭和 reverse direction；
- cancellation 在 pending read、两方向 relay、idle timeout 和已取消启动前的行为；
- slow client 的 bounded buffers；
- BufferPool exhaustion/reuse；
- stream/lifetime executor mismatch；
- retirement、socket destruction receipt 和 native failure boundary。

另有 clang-format dry-run、`git diff --check` 通过。构建、测试和 benchmark 结束后确认没有本轮启动的 Prism、mihomo、iperf3 或 NativeLoopbackM0 残留 PID。

## G0 裸链路

G0 使用历史保留的 loopback iperf3 证据；本轮没有重新启动 iperf3。记录值为：

| 流数 | 接收基线 |
| ---: | ---: |
| 1 | 28.456978 Gbit/s |
| 8 | 301.080676 Gbit/s |
| 32 | 365.093453 Gbit/s |

硬件与原始输出见现有 [`NativeGateBaselineReport.md`](NativeGateBaselineReport.md)。G0 只建立 raw loopback baseline，不替代代理 gate。

## 最终二进制三轮结果

Workload 与门槛保持用户指定值：G1/G3 single 为 1 GiB 单向下行；G2/G3 echo 为 8 流、每流 2 MiB 双向，native client 校验 payload 和半关闭。每一轮都是 Prism 后 mihomo 的完整顺序，worker/GOMAXPROCS=1。

### SOCKS5

单位 MiB/s；绝对门槛 G1=1100、G2=3000。

| 轮次 | Prism G1 | mihomo G1 | Prism G2 | mihomo G2 | 绝对结论 |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 892.3 | 487.2 | 1785.7 | 1030.1 | G1 FAIL，G2 FAIL |
| 2 | 178.9 | 267.5 | 1688.8 | 1955.8 | G1 FAIL，G2 FAIL |
| 3 | 495.2 | 319.1 | 1976.1 | 1996.9 | G1 FAIL，G2 FAIL |

### VLESS 明文

单位 MiB/s；绝对门槛 single=1100、echo=3000。

| 轮次 | Prism single | mihomo single | Prism echo | mihomo echo | 绝对结论 |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 2056.7 | 354.4 | 1145.0 | 1234.6 | single PASS，echo FAIL |
| 2 | 803.6 | 293.3 | 1627.2 | 1287.5 | single FAIL，echo FAIL |
| 3 | 796.8 | 400.1 | 1427.9 | 862.4 | single FAIL，echo FAIL |

相对 mihomo 的 90%/95% 比例在不同轮次随主机背景活动明显变化；它不能挽救绝对门槛失败，也不能把三轮不稳定结果判定为 PASS。最终 M1 状态：

- G1 SOCKS5：FAIL（3 轮绝对门槛均未达到）。
- G2 SOCKS5：FAIL（3 轮绝对门槛均未达到）。
- G3 VLESS single：NOT_PROVEN/FAIL（1/3 轮绝对门槛达到）。
- G3 VLESS echo：FAIL（3 轮绝对门槛均未达到）。
- M1：FAIL，不能进入 M2。

## G4–G10

本轮没有执行符合用户门槛的 TLS、AEAD、QUIC、内存回落、CPU/GiB 或多 worker 扩展验收：

- G4 Trojan-TLS/VLESS-TLS/AnyTLS：未测量。
- G5 SS2022：未测量。
- G6 VMess 明文/TLS：未测量。
- G7 Hysteria2/TUIC：未测量。
- G8 内存：未测量。
- G9 CPU/GiB：未测量。
- G10 1/2/4/8/16 worker：未测量。

这些项目不是由 CTest、单次 SOCKS/VLESS 吞吐或历史报告代替的。

## 当前阻塞与下一步

M1 当前主要阻塞是 direct TCP bulk 在本机 native workload 下仍没有稳定达到绝对 G1/G2/G3 门槛，尤其是 8 流 2 MiB echo 的绝对 3000 MiB/s 门槛。已有 timing 证据显示每个 64 KiB 读基本对应一次写，没有系统性短写；剩余热点集中在 Windows loopback/AFD completion 调度和每块 awaitable 边界，不能再用 mock stream、缩小 workload 或相对 mihomo 的单轮结果替代。

下一轮应继续保持同一客户端、同一 workload 顺序和源码到二进制 hash，针对当前 direct TCP completion 路径做 ETW/WPA 或等价可复核 profile；若三次单变量实验仍无稳定提升，按任务要求请求新的方案决策。M2–M6 与旧 Transmission 删除证明必须等 M1 gate 通过后再做。

