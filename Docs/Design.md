# Prism 架构

## 用一句话理解

Prism 从 JSON 配置中准备账户、协议和网络入口；启动后由 listener 接收客户端连接，再按 binding 将连接交给对应协议处理，协议认证成功后使用通用 DNS、拨号和 relay 能力访问上游。停机时，Application 协调入口和服务逐步停止接收、取消活动任务并等待资源退出。

## 范围

`Include/Prism/` 保存当前公开生产接口，`Src/Prism/` 保存实现与私有头，`Test/Prism/` 保存对应功能测试。旧 `include/prism/`、`src/prism/` 和旧测试实现已退役；旧 API 不属于当前接口。

每个生产模块由自己的 CMake target 清单管理公开头、私有头和 `.cpp`。含真实 `.cpp` 的模块使用编译库，纯契约和值类型/开放模板保留 `INTERFACE` target。CMake target 和源码 include 共同表达模块依赖；不能仅凭目录名或 target 名称推断边界。

## 启动路径

进程入口是 `Src/Prism/Application/PrismMain.cpp`。入口从命令行第一个位置参数取得配置路径；没有参数时，读取可执行文件同目录的 `Prism.json`；传入 `--hash-admin-password` 时进入管理员口令 `scrypt` 哈希生成辅助入口。入口还设置环境变量密钥解析器。

公开的 `App::Start()` 声明位于 `Include/Prism/Application/App.hpp`，实现位于 `Src/Prism/Application/Startup/Start.cpp`。启动流程构造并校验配置代次，准备进程服务、协议 provider 与承载绑定，启动网络入口和 Operations 服务，最后发布 readiness。`StartTxn` 位于 `Src/Prism/Application/Startup/StartTransaction.hpp`，是 Application 的私有启动回滚实现；启动中途失败时由该事务回滚已创建的资源。

可执行 target 名为 `Prism`，输出到 `build/src/`。构建后默认配置会复制到可执行文件旁。

第一次读启动代码时，可以按下面顺序跳转：

1. `PrismMain.cpp` 是操作系统启动 Prism 时进入的程序入口；它处理命令行配置路径并调用应用对象。
2. `App::Start()` 是公开启动接口；它把“读配置、检查配置、装配依赖、启动 listener”等启动步骤串起来。
3. `Src/Prism/Application/Startup/` 目录存放启动流程；`Src/Prism/Application/Startup/StartTransaction.hpp` 负责启动失败时回收已创建的资源。
4. 只有启动流程成功后，程序才打印 `PrismReady`。它表示服务启动阶段完成，不代表每个外部客户端请求都已验证成功。

## 模块职责

| 模块 | 拥有的责任 |
| --- | --- |
| `Infra/` | 执行上下文、任务生命周期/取消/drain、内存/缓冲资源池、异常与通用基础设施。 |
| `Telemetry/` | 诊断日志、运行统计事件环、数值快照和直方图。 |
| `Account/` | 账户认证租约、生效限制、带宽及流量信用。 |
| `Contracts/` | 跨模块共享的 typed I/O、流/数据报、准入与服务表面契约。 |
| `Network/` | `Boundary/`（UDP/QUIC 入口、CID 分发）、`Packet/`（数据报分类与出站关联）、`Dns/`（DNS 解析与缓存）、`Dialer.cpp`（出站拨号）与 `Transport/`（typed I/O、转发与 TLS 激活）。 |
| `Protocols/` | 按 `Common/`、`Http/{V1,V2,V3}/`、`Proxy/`、`Multiplex/`、`Quic/`、`Tls/` 及载体协议（`Reality/`、`Restls/`、`ShadowTls/`、`WebSocket/`、`Xhttp/`、`Gun/`）组织的协议 wire、认证、状态机与会话行为。 |
| `Runtime/` | worker、listener、session 调度与协议识别分发。 |
| `Application/` | `Configuration/`（配置校验）、`Composition/`（冷路径装配与协议目录）、`Startup/` 与 `Shutdown/`（启停与重载）及 `Admin/`（管理 API）。 |

Composition 的 [`ProtocolCatalog`](../Include/Prism/Application/Composition/ProtocolCatalog.hpp) 是内建协议和承载的静态身份及能力目录，单独封装在轻量 target `PrismBuiltinCatalog` 中供 `PrismConfiguration` 与启动注册表复用，避免配置校验传递依赖 `Runtime/` 与各具体协议实现；实际准备、绑定与协议行为仍由 `PrismComposition` 装配各协议模块完成。同理，`Infra/` 将密码学原语（`PrismCrypto`）与 SQLite 存储执行器（`PrismStorageExec`）从基础 target `PrismFoundation` 拆出，使各消费方按需链接最小闭包。

运行统计由数据面按数值身份提交，控制线程聚合并维护当前代次有界的资源历史。管理 API 仅查询已归集的窗口。额度执行由传输前的账户授权与实际写入后的结算负责，独立于观察队列。持久化请求交给存储执行域。[管理 API 与统计口径](Tutorial/Operations.md)

## 请求与关闭

监听入口接收连接或数据报后，Runtime/Boundary 将工作交给已编译的识别与协议绑定。协议模块处理自己的 wire 与认证；成功识别后交付唯一 typed data-plane，Runtime 和 Net 负责通用调度及出站传输。

每个资源需要有清楚的 owner、executor、取消路径、半关闭语义、最终关闭者和 drain 行为。协议代码不负责 Application 启停或跨协议 registry；Runtime 与 Boundary 不实现具体协议装配。

控制线程安排维护，持有资源的执行器负责实际回收。工作线程处理自身的根会话、任务和拨号资源。多协议共用 QUIC 入口时，[应用维护回调](../Src/Prism/Application/Shutdown/Shutdown.hpp)通过弱引用向 UDP 监听执行器投递清理请求。[入口注册表](../Src/Prism/Network/Boundary/Quic/Admission.cpp)释放过期的重组数据和相应准入租约。已交付的连接由协议模块继续管理。

可以用这条简化路径理解一次代理请求：

1. 客户端连接配置的 TCP、UDP 或 QUIC 入口。
2. Runtime 或 Boundary 把连接交给已启动时编译好的协议 binding。
3. 对应协议读取自己的 wire 格式并执行认证；协议解析和认证逻辑归协议模块所有。
4. Runtime 取得拨号结果，将端点和协议回复动作交给 Net。Net 在入站执行域登记端点，发送回复并启动转发。
5. 连接结束时，协议和传输 owner 关闭自己持有的资源；Application 停机时等待这些 owner 完成 drain。

原生 TLS 的独占数据面由 Transport 激活。它等待原有 I/O 退出，在 TLS 执行域交接实际 TCP 叶和未消费的密文。WebSocket 在 Upgrade 完成后沿同一入口接入。 [TLS 激活](../Src/Prism/Network/Transport/Encrypted.cpp) · [WebSocket 接入](../Src/Prism/Protocols/WebSocket/Stream.cpp)

Hysteria2 的认证和原始流会话分别由协议模块的 HTTP/3 准入和 [`StreamSess`](../Include/Prism/Protocols/Proxy/Hysteria2/Session/StreamSession.hpp) 处理；请求解析与响应编码辅助位于模块私有头 [`StreamWire`](../Src/Prism/Protocols/Proxy/Hysteria2/Detail/StreamWire.hpp)。

这里的“编译好的 binding”是指启动时已经根据配置完成选择和检查，数据传输时直接调用已准备好的类型化对象；它不是把用户配置编译成机器码。

公共接口优先表达真实领域类型与生命周期。不得以万能 context、无关字段参数包、旧接口别名或 fallback 维持第二套正式事实。详细规则见 [所有权与生命周期](Standards/Ownership.md)。

## 多路复用控制帧

Smux 和 Yamux 共用会话读循环与有序写队列。各自的帧策略把输入归类为流事件或控制动作；会话负责接纳回复帧、停止新建流和传播终态，不在接收协程等待底层写入。入口见 [帧策略契约](../Include/Prism/Protocols/Multiplex/Framing.hpp) 和 [帧分发](../Include/Prism/Protocols/Multiplex/Session/Frames.hpp)。

Yamux 收到 Ping 请求时，按原标识排队回复 ACK；收到 ACK 不再回复。正常 GOAWAY 阻止本端新建流，已有流继续工作；对端报告协议或内部错误时，会话向已有流交付相应终态。回复帧和数据帧共用待写字节预算，回复无法入队时关闭会话并保留失败原因。
