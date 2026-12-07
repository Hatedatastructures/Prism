---
name: transport-audit
description: 修改 Prism 传输分帧、padding、流控、多路复用、双向转发、半关闭、流量统计或 UDP 出站关联时使用。检查帧和流状态、背压、超时与结束次序。
---

# 传输数据面审计

## 数据面职责

先从改动路径找到 owner，再按相关行选择检查项。

| 路径 | 当前实现位置 | 必查项 |
| --- | --- | --- |
| 传输层 | `Include/Prism/Network/Transport/` 与 `Src/Prism/Network/Transport/`，含 `Io/`、`Activity/` | 帧长与分片顺序、最大帧与最大缓冲、读写背压与短写、活动预约 |
| 多路复用 | `Include/Prism/Protocols/Transport/Mux/` 与 `Src/Prism/Protocols/Transport/Mux/` | 帧头边界与整数溢出、stream 状态机、窗口更新与背压、mux 级关闭的残留 |
| TCP 隧道转发 | `Src/Prism/Network/Transport/Relay/Lane.cpp`、`Src/Prism/Network/Transport/Relay/Session.cpp`、`Src/Prism/Network/Relay.cpp`、`Src/Prism/Runtime/Session/DataRelay.cpp` | 双向 EOF 与半关闭、部分读写、relay 退出后的释放顺序、空闲超时与统计刷入 |
| UDP 出站 | `Src/Prism/Network/Packet/AssociationFactory.cpp`、`Src/Prism/Network/Packet/Egress.cpp` | 数据报边界、来源过滤、关联容量、取消与真实排空 |

协议 mux owner 管理帧和流状态；底层 transport、Runtime 调度及 Composition 装配分别由各自模块负责。修改前核对模块 CMake 和真实调用者，不把跨模块关闭责任挪进 mux。

<!-- prism-anchor:mux-implementations
type=dir-set
parent=Include/Prism/Protocols/Transport/Mux
exclude=Detail, Root, Session, Stream
-->
H2Mux, SingMux, Smux, Yamux
<!-- /prism-anchor -->

<!-- prism-anchor:transport-data-plane-owners
type=path-set
-->
Include/Prism/Network/Transport/, Src/Prism/Network/Transport/, Src/Prism/Network/Transport/Relay/Lane.cpp, Src/Prism/Network/Transport/Relay/Session.cpp, Src/Prism/Network/Relay.cpp, Src/Prism/Network/Packet/AssociationFactory.cpp, Src/Prism/Network/Packet/Egress.cpp, Src/Prism/Runtime/Session/DataRelay.cpp
<!-- /prism-anchor -->

## 通用检查

1. 所有长度字段都有上限，截断帧与恶意长度不会导致越界读取或异常分配。
2. 核对跨 `co_await` 借用的存活依据。恢复后重新取得可能失效的引用、迭代器、`span` 和 socket。
3. 关闭路径幂等，存在唯一最终关闭者，不遗留 stream、timer、channel 或 detached 任务。
4. 读写协程并发修改状态时有 strand、executor 或原子协议。
5. 统计与日志不泄露明文、密钥或不必要的目标信息。
6. 性能结论来自可重复测量：用同一负载下的开关前后对照，不引用未经复现的数值。

## 传输层专有

- padding、帧合并与解密的顺序；最大帧、空帧、零长度与截断的处理。
- 随机性来源、可复现测试和失败时的退化行为。
- 不使用"熵标准差 0.8""心跳 20%""开销 15%-60%"等无证据阈值。
- 不擅自加入 SNI 轮换、模拟浏览器或随机流量注入。
- padding 与缓冲上限必须防止无界内存增长。

## 多路复用专有

当前 mux 实现位于 `Include/Prism/Protocols/Transport/Mux/`，共有四套：**Smux、Yamux、H2Mux、SingMux**，共用 `Detail/`、`Root/`、`Session/`、`Stream/` 支撑结构。审计时先确认目标实现，四者的帧格式和流状态机并不相同。

- 新建、激活、半关闭、重置、删除 stream 的完整状态机。
- 控制帧、数据帧、窗口更新和最大 stream 限制的顺序。
- 读循环、写队列、并发写、flush 与事件循环退出。
- 修改 h2mux 控制帧时运行对应单测和 E2E 测试。

## 隧道转发专有

- 分别审查读方向和写方向，不把一个方向的 EOF 当作另一方向立即失败。
- TCP half-close、全关闭、超时和取消时的剩余数据语义。
- 空闲 timer 与真实流量更新竞争，导致过早驱逐或永不超时。
- 走底层 socket 前，按[载体链借用约定](../../../Docs/Standards/Ownership.md#关闭次序)逐层查预读、粘滞终态、读超时和协议处理。任一项限制透传时，继续通过对应载体读写。两向 I/O 退出后释放预约，再等待原载体关闭和 drain。

## UDP 出站

- 核对数据报的长度边界和回复的来源过滤。区分上行字节数和收到的回复结果。
- 沿关联的创建、容量检查、取消和关闭路径，确认在途收发退栈后才释放关联和 socket。用 `Test/Prism/Network/Net/Socket/` 的用例核对真实收发、错误来源、超时和未决操作收尾。

## 验证

传输层覆盖不同 payload、边界长度、重复/丢失/截断、padding 开关、背压、半关闭和取消。协议帧覆盖合法帧、截断帧、未知类型、错误 stream id、窗口边界、最大 stream、reset、半关闭、背压和完整 session close。隧道覆盖双向数据、单向 EOF、半关闭、部分读写、上游失败、超时、取消、重复 close 和统计刷入。

## 相关入口

协程和生命周期见 `async-audit`，错误链见 `error-leak-audit`，所有权与载体链约定见 `Docs/Standards/Ownership.md`。代码风格与接口契约见 `prism-coding-style`。
