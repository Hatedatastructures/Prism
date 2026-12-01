# Prism 源码导读

追一条 TCP 连接时，从 [`Session::RunCore()`](../../Src/Prism/Runtime/Session/Session.cpp) 进入。它先等待 `SessionRecognitionAdmission::Run()` 选中并调用协议处理器，再通过 `SessionDataPlaneRelay::Run()` 运行协议交出的数据面。遇到陌生的类型名，可以在本文搜索类名，再打开对应的实现。

## 模块依赖

`Include/Prism/` 放公开接口和模板实现，`Src/Prism/` 放编译单元和私有头。下图的箭头从使用者指向被依赖模块，展示与接入和转发相关的主要 CMake 依赖。 [链接声明](../../Src/Prism/CMake/PrismLinks.cmake) · [模块职责](../Architecture.md)

```mermaid
flowchart LR
    E["Prism"] --> A
    A["Application"] --> C["Composition"]
    A --> R["Runtime"]
    A --> B["Boundary"]
    A --> O["Operations"]
    C --> R
    C --> P["Protocols"]
    R --> N["Net"]
    R --> K["Contract"]
    B --> K
    P --> K
    N --> T["Transport"]
    P --> T
```

运行时，`Runtime` 通过 `Contract::StreamFactory` 调用具体协议。这个对象由 `Composition` 创建，再由 `Application` 随入口的识别规则装进去。UDP/QUIC 入口同样通过传入的契约对象调用协议工厂。源码中常见的 `Net::` 是 `boost::asio` 的命名空间别名。Prism 自己的 DNS、拨号和转发实现在 `Prism::Network`。 [TCP 工厂接口](../../Include/Prism/Contract/Ingress/StreamFactory.hpp) · [QUIC 工厂接口](../../Include/Prism/Contract/Ingress/QuicConnection.hpp) · [拨号实现](../../Src/Prism/Net/Dialer/Dialer.cpp)

## 启动时建立协议绑定

`main() → Application::Run() → Application::Start()`。启动先加载并校验配置，创建账户、DNS 和 worker 等服务，再准备协议和承载。`ProtocolServices::Bind()` 调用 `BuildProviderCatalog()` 得到协议实例，调用 `MakeTcpProfiles()` 为每个 TCP 监听器创建识别规则和工厂解析函数。初始运行快照发布后才启动监听器。 [进程入口](../../Src/Prism/Application/Main/PrismMain.cpp) · [启动事务](../../Src/Prism/Application/Startup/Start.cpp) · [装配协议](../../Src/Prism/Application/Startup/Detail/Protocol.hpp) · [发布并启动入口](../../Src/Prism/Application/Startup/Detail/Boundary.hpp)

| 类型 | 负责什么 |
| --- | --- |
| [`Application::RuntimeState`](../../Src/Prism/Application/Startup/Detail/RuntimeState.hpp) | `Application::Start()` 创建的进程级运行状态，持有控制事件循环、运行时、入口和管理服务。 |
| [`ConfigurationGeneration`](../../Include/Prism/Application/Configuration/ConfigurationGeneration.hpp) | 一次校验完成的配置，含代次 ID 和能力。服务准备阶段可以按 `SecretRef` 取已解析的秘密值。 |
| [`RuntimeGenerationSnapshot`](../../Include/Prism/Application/RuntimeGenerationSnapshot.hpp) | 同一代的配置、账户和实际运行服务。其服务图包含协议绑定、worker 会话服务和数据报入口选择。 |
| [`GenerationPublication`](../../Include/Prism/Runtime/GenerationPublication.hpp) | 发布当前快照。监听器接入时取得当前代次，账户准入与代次一起发布。 |
| [`GenerationPin` 和 `GenerationUseLease`](../../Include/Prism/Foundation/Generation/Lifetime.hpp) | `Pin` 持有快照引用。`UseLease` 登记一次活跃使用，旧服务在使用者结束后才能退休。 |
| [`PreparedCatalog` 和 `FrozenCatalog`](../../Include/Prism/Composition/Provider/ProviderCatalog.hpp) | `Compile()` 产生准备好的类型化协议材料。`Freeze()` 将这些材料移入一次性的绑定事务，`Bind()` 消费它们并创建运行对象。 |
| [`BoundCatalog`](../../Include/Prism/Composition/Provider/BoundCatalog.hpp) | 已完成装配的协议和 mux 绑定的目录。组装候选时按协议实例 ID 取绑定，关闭代次时由它发起对应的 `Close/Drain`。 |
| [`CandidateBinding`](../../Include/Prism/Composition/Recognition/CandidateModel.hpp) | 一项识别候选，由候选描述和可调用的 `StreamFactory` 组成。 |
| [`ListenerRecognitionBinding`](../../Include/Prism/Runtime/Session/Services.hpp) | 一对供入口使用的值，`Profile` 保存识别规则，`ResolveCandidate` 将选中的 `CandidateId` 映射到工厂。 |

以 SOCKS5 为例，`PrepareTcp()` 把该实例的 TCP/UDP 开关和认证服务交给 `Socks5::Prepare()`，`FrozenCatalog::BindInstance()` 调用 `Socks5::Bind()`。生成入口候选时，`WithAdmission()` 可以为这条 binding 派生 UDP/mux 策略，同时共享原来的 `BindingState`。所以沿指针追踪时，候选里的 `Binding` 可以与目录里的对象不同，底下的协议材料和生命周期仍由同一份状态持有。 [准备 SOCKS5](../../Src/Prism/Composition/Provider/Instance/Preparation.cpp) · [实例绑定](../../Src/Prism/Composition/Provider/ProviderCatalog.cpp) · [候选组装](../../Src/Prism/Composition/Provider/Candidate/Detail/Projection.hpp) · [共享状态](../../Src/Prism/Protocols/Socks5/Binding.cpp)

## 一条普通 TCP 连接

仓库默认配置的 `tcp-main` 使用 `Configured` 识别，启用的 `binding-socks5` 引用 `protocol-socks5`。这个入口没有指定候选 ID，`ProfileBuilder` 会选用唯一的候选。 [默认配置](../../Include/Prism/Application/Configuration/PrismConfiguration.json) · [候选选择](../../Src/Prism/Composition/Recognition/ProfileBuilder.cpp)

```text
TcpListener::AcceptLoop
  → 保存当前配置快照，投递给 Worker
  → TcpListener::StartSession
      → SessionFactoryRunner 创建 Runtime::Session
  → Session::RunCore
      → SessionRecognitionAdmission::Run
          → 识别候选 → ResolveFactory → StreamFactory::Accept
          → Socks5::Binding::Accept → AcceptPrepared
          → 将 ProtocolDataPlane 交回 Session
      → SessionDataPlaneRelay::Run
          → 普通流拨号、应答、转发，或运行数据报 / mux session
```

[接入与派发](../../Src/Prism/Runtime/Listener.cpp) · [创建 Session](../../Src/Prism/Application/Startup/Detail/BoundaryServices.hpp) · [协议接入](../../Src/Prism/Runtime/Session/Recognition/Admission.cpp) · [执行数据面](../../Src/Prism/Runtime/Session/DataPlane/Relay.cpp)

| 类型或符号 | 怎么沿它读下去 |
| --- | --- |
| [`Runtime::Process`](../../Include/Prism/Runtime/Process.hpp) | 进程内的运行时 owner，持有 worker 组和共享运行资源。 |
| [`WorkerGroup`](../../Include/Prism/Runtime/WorkerGroup.hpp) / [`Worker`](../../Include/Prism/Runtime/Worker.hpp) | 组负责定位 worker 和投递工作。单个 worker 提供执行域、根任务表和转发缓冲池。 |
| [`TcpListener`](../../Src/Prism/Runtime/Listener.cpp) / [`TcpListenerResources`](../../Include/Prism/Runtime/TcpListenerResources.hpp) | 监听器接收连接并派发。资源对象保存共享的 TCP 连接额度与会话注册表。 |
| [`SessionFactoryRunner`](../../Src/Prism/Application/Startup/Detail/BoundaryServices.hpp) | `Application` 装给 TCP listener 的创建回调。从连接固定的快照里取对应 worker 服务，再用 `ListenerId` 选取 `Profile` 和 resolver，最后构造 `Session`。 |
| [`SessionServices`](../../Include/Prism/Runtime/Session/Services.hpp) / [`SessionRunContext`](../../Include/Prism/Runtime/Session/RunContext.hpp) | 前者是创建会话时装入的依赖，包括识别、拨号和缓冲资源。后者是 `RunCore()` 在一次运行里建立的工作状态，供识别和数据面阶段共同使用。 |
| [`Session`](../../Src/Prism/Runtime/Session/Session.cpp) | 一条通用 TCP 会话的执行入口。`RunCore()` 跑协议接入和数据面，`Run()` 收尾并等待相关资源退出。 |
| [`Profile`](../../Include/Prism/Runtime/Recognition/Profile.hpp) / [`ProbeBuffer`](../../Include/Prism/Runtime/Recognition/ProbeBuffer.hpp) | `Profile` 持有已编译的识别候选和选择规则。`ProbeBuffer` 持有识别阶段读到的字节，方便后续候选继续消费。 |
| [`StreamFactory`](../../Include/Prism/Contract/Ingress/StreamFactory.hpp) | 具体协议的接入接口。`Accept()` 收到已接入的传输及请求上下文，返回 `AcceptOutcome`。在 IDE 里沿这个虚调用找实现时，用 `ResolveFactory()` 得到的候选作为线索。 |
| [`InboundAdmission`](../../Include/Prism/Contract/Ingress/InboundAdmission.hpp) | 握手期间登记入站资源。`Admit()` 校验并移交结果，`Reject()` 保留失败首因并安排关闭、排空。 |
| [`ProtocolDataPlane`](../../Include/Prism/Contract/Ingress/DataPlane.hpp) | 协议接入的成功结果。它可以携带目标、账户租约及拨号后应答回调。`Root` 的三个分支分别是普通流、数据报会话和 mux 根会话。 |

多个内层候选共用一个 TLS 承载时，`ProfileBuilder` 可以组装一层 `InnerProtocolFactory`。外层接入后，这个工厂在解包后的流上选中并调用内层协议。查这种组合从 `MakeInnerProtocolDispatch()` 开始。 [外层候选构造](../../Src/Prism/Composition/Recognition/ProfileBuilder.cpp) · [内层接入](../../Src/Prism/Composition/Recognition/LayeredCandidateFactory.cpp)

### 进入 SOCKS5 模块之后

`Binding::Accept()` 是对 `StreamFactory` 的实现。它先准备 `InboundAdmission`，再由 `AcceptPrepared()` 拿到绑定策略和认证服务，进入同模块的自由函数 `Socks5::Accept()`。自由函数为这一条连接创建 `Conn`，调用 `ConnHandshake::ReadHandshake()` 并返回解析出的请求和连接。 [协议入口](../../Src/Prism/Protocols/Socks5/Binding.cpp) · [连接创建](../../Src/Prism/Protocols/Socks5/Socks5.cpp)

`BindingState` 保存同一协议实例可共享的材料与 `BindingLifetime`。`Conn` 则是每条连接自己的传输包装，持有 `ConnTransport`、`ConnAuth`、`ConnHandshake`。查认证服务的调用看 `ConnAuth::UserpassAuth()`，查握手读取顺序看 `ConnHandshake::ReadHandshake()`，查预读保留和读取终态看 `ConnTransport::ReadExact()`。 [绑定状态](../../Include/Prism/Protocols/Socks5/Binding.hpp) · [连接包装](../../Include/Prism/Protocols/Socks5/Conn.hpp) · [认证](../../Include/Prism/Protocols/Socks5/ConnAuth.hpp) · [握手](../../Include/Prism/Protocols/Socks5/ConnHandshake.hpp) · [连接 I/O](../../Include/Prism/Protocols/Socks5/ConnTransport.hpp)

回到 `Binding::CompleteAccepted()` 可以看到具体交接。普通 CONNECT 返回 `StreamDataPlane` 和 `PostDial`，后者接收拨号结果并编码 SOCKS5 应答。`UDP ASSOCIATE` 交付 `UdpAssoc`，已配置 mux 的分支交付 mux 根会话。 [命令分支](../../Src/Prism/Protocols/Socks5/Binding.cpp)

### 同一个 TCP socket 的包装链

以默认 SOCKS5 TCP 入口为例。识别阶段保留了预读字节时，装好 `Conn` 后，可以沿普通读写接口看到下面的入站链。箭头表示一次读取需要继续向下转发时走的方向。`ConnTransport` 或 `PreviewTransport` 还有可用的缓存字节时，这次读可以在当前层完成。

```mermaid
flowchart TD
    C["Socks5::Conn<br/>通过成员 ConnTransport 读写"] --> B["BoundTransmission<br/>登记并转发 I/O"]
    B --> P["PreviewTransport<br/>先交付识别时的预读"]
    P --> R["Reliable<br/>驱动 TCP socket"]
    R --> S["TCP socket"]
```

| 包装 | 谁加上它 | 多做了什么 |
| --- | --- | --- |
| [`Reliable`](../../Src/Prism/Transport/Reliable.cpp) | [`ListenerAdmissionOwner::Prepare()`](../../Src/Prism/Runtime/ListenerAdmissionOwner.cpp) | 把接收后的 socket 接入通用传输接口，实际调用 `async_read_some()`。 |
| [`PreviewTransport`](../../Src/Prism/Transport/Preview.cpp) | [`ProbeBuffer::Replay()`](../../Src/Prism/Runtime/Recognition/ProbeBuffer.cpp) | 保存通用识别阶段已读的前缀或终态。下一层接手时先收到这部分字节，再从原传输继续读。 |
| [`BoundTransmission`](../../Include/Prism/Protocols/Common/BindingLifetime.hpp) | [`Socks5::Binding::AcceptPrepared()`](../../Src/Prism/Protocols/Socks5/Binding.cpp) | 通过 `BindingLifetime::Activity` 取得原载体，在每次读写期间持有活动预约。关闭绑定时可以等待这批 I/O 退出。 |
| [`Socks5::Conn`](../../Include/Prism/Protocols/Socks5/Conn.hpp) | [`Socks5::Accept()`](../../Src/Prism/Protocols/Socks5/Socks5.cpp) | 管这条连接的协议状态。成员 `ConnTransport` 保留 SOCKS5 握手过程中多读到的字节，后续读写继续向内转发。 |

`Transmission::ReadSome()` 是基类前门，登记操作后会调用实际对象的虚函数 `StartRead()`。调试这个栈时，先看实际类型的 `StartRead()`，再沿 `NextLayer()` 找它持有的内层。`ProbeBuffer::Replay()` 在这条路径创建的是 `PreviewTransport`，函数名是重放预读字节的动作。 [读操作派发](../../Src/Prism/Transport/Transmission.cpp) · [预读交接](../../Src/Prism/Runtime/Recognition/ProbeBuffer.cpp)

附近还有几个专门管理交接的对象。`InboundAdmission` 负责握手期间资源的登记、移交和拒绝清理，`ProtocolDataPlane` 负责携带握手结果。`ActiveTransports` 登记会话的实际资源，并返回带保活预约的别名指针。这个指针的 `get()` 仍指向原来的传输对象，读写时入口仍是它的 `ReadSome()`。 [握手资源交接](../../Include/Prism/Contract/Ingress/InboundAdmission.hpp) · [结果类型](../../Include/Prism/Contract/Ingress/DataPlane.hpp) · [创建传输视图](../../Src/Prism/Runtime/ActiveTransports.cpp)

## TCP 出站与传输对象

`SessionDataPlaneRelay::RunDialAndRelay()` 调用 `DialMiddleware`。装配进 `SessionServices::Dial` 的函数通过 `WorkerDialService` 进入 `Dialer`，后者调用 DNS resolver 并连接目标。拨号之后，Runtime 安装出站传输并处理协议应答，再按条件选择 `RunNativeRelay()` 或 `RelayMiddleware`。 [调度与分支](../../Src/Prism/Runtime/Session/DataPlane/Relay.cpp) · [拨号服务装配](../../Src/Prism/Application/Assembly/Worker/Session.cpp) · [DNS 与拨号](../../Src/Prism/Net/Dialer/Dialer.cpp)

`RunNativeRelay()` 经 `RelaySession` 检查并预约可移交的载体链。准备好两端的 `IByteStream` 后，由 `RelayLane` 直接驱动字节流，原链的预约保留到转发退栈。`RelayMiddleware` 则把已安装的传输交给 `Network::Relay::Run()`。因此跟踪传输阶段的读操作时，可以先在这个分支点确认该连接当前的入口。 [载体链预约](../../Src/Prism/Transport/RelaySession.cpp) · [原生转发](../../Src/Prism/Runtime/Session/DataPlane/NativeRelay.cpp) · [通用转发](../../Src/Prism/Runtime/Middleware/Builtin/Relay.cpp)

| 类型 | 持有或操作什么 |
| --- | --- |
| [`Transmission`](../../Include/Prism/Transport/Transmission.hpp) / `SharedTransmission` | 异步传输接口及其共享引用，提供读写、取消、写半关闭和关闭等操作。协议握手阶段沿这个接口工作。 |
| [`Reliable`](../../Include/Prism/Transport/Reliable.hpp) | 以 TCP socket 实现 `Transmission`。上面可以继续包协议自己的传输层，例如 `Socks5::Conn`。 |
| [`PreviewTransport`](../../Include/Prism/Transport/Preview.hpp) | 让下一层先读到预读前缀，再继续读底层传输。`ProbeBuffer::Replay()` 在有预读或读取终态时创建它。 |
| [`IByteStream`](../../Include/Prism/Transport/IByteStream.hpp) / [`TcpStream`](../../Include/Prism/Transport/TcpStream.hpp) | 单 owner 字节流接口与 TCP 实现，供连接字节泵驱动。 |
| [`RelaySession`](../../Include/Prism/Transport/RelaySession.hpp) | 在载体的原执行域预约并借用可直接读取或移交的载体链，保留预读和收尾所需的状态。 |
| [`RelayLane`](../../Include/Prism/Transport/RelayLane.hpp) | 驱动一条连接的两个方向各自读写，维护缓冲、空闲超时、写半关闭以及退出等待。 |
| [`BytePool`](../../Include/Prism/Foundation/Memory/BytePool.hpp) / [`BufferPool`](../../Include/Prism/Transport/BufferPool.hpp) | 进程内共享的字节资源与 worker 上的转发缓冲租约。查 worker 如何取得它们，见 [Worker 构造](../../Src/Prism/Runtime/Worker.cpp)。 |

## UDP 与 QUIC 入口

配置了 UDP 或 QUIC 入口时，`Boundary::DatagramListener` 从 UDP socket 收包，`DatagramClassifier` 做入口分类，`BoundaryDispatcher` 将包转给相应处理者。应用将当前代次的 `DatagramIngressSelection` 交给 dispatcher，供新接入选择使用。已经建立的 QUIC 连接由连接表定位。 [启动数据报入口](../../Src/Prism/Application/Startup/Detail/BoundaryServices.hpp) · [分发顺序](../../Src/Prism/Boundary/Contract/BoundaryDispatcher.cpp)

| 类型 | 对应的职责 |
| --- | --- |
| [`DatagramIngressSelection`](../../Include/Prism/Contract/Ingress/Datagram/Selection.hpp) | 将同一运行代次的原生 UDP 绑定和 QUIC 绑定作为一次选择交给入口。 |
| [`QuicPacketGateway`](../../Include/Prism/Boundary/Quic/QuicPacketGateway.hpp) | 提供入口就绪状态和共用的 QUIC 准入预算，也有显式一对一入口。生产连接的 CID/peer 映射由 `QuicConnectionRegistry` 持有。 |
| [`QuicConnectionRegistry`](../../Include/Prism/Boundary/Quic/Connection/Registry.hpp) | 按连接 ID 等信息定位已有连接。新连接准入时通过对应的 `QuicConnectionFactory` 创建连接 owner，再登记路由和关闭回执。 [准入实现](../../Src/Prism/Boundary/Quic/Connection/Admission.cpp) |
| [`Socks5::UdpAssoc`](../../Src/Prism/Protocols/Socks5/UdpAssoc.cpp) | 走 TCP `UDP ASSOCIATE` 创建的协议会话。它绑定关联专用的 UDP 端口，通过控制连接回复地址，随后处理 SOCKS5 数据报及控制连接退出。 [端口绑定](../../Src/Prism/Protocols/Socks5/UdpAssocBindGate.cpp) |

## 管理、重载与关闭

管理入口由 [`Operations::Controller`](../../Include/Prism/Operations/Controller.hpp) 持有独立管理线程、`HttpServer` 和 `Router`。`HttpServer` 管理 HTTP listener 与连接，`Router` 将类型化查询或命令交给启动时装入的 handler。实际读取 Runtime 状态、执行配置重载等操作由 `Application` 的 handler 完成。 [HTTP listener](../../Include/Prism/Operations/HttpServer.hpp) · [路由接口](../../Include/Prism/Operations/Router.hpp) · [Application 装入的 handler](../../Src/Prism/Application/Operations/Startup/Detail/Startup.hpp)

热重载先准备候选配置和服务图，再发布新一代快照。运行中的 TCP 会话保持自己取得的快照。应用通过使用租约和退役流程，等待旧代次的资源退出。worker 数量和 listener 地址等变更由重启策略判定。 [发布事务](../../Src/Prism/Application/Reload/Transaction/Detail/Publication.hpp) · [代次回收](../../Src/Prism/Application/Shutdown/Detail/GenerationRetirement.hpp) · [重启字段判定](../../Src/Prism/Application/Reload/RestartPolicy.cpp)

| 类型或符号 | 看关闭问题时找什么 |
| --- | --- |
| [`SessionControl`](../../Include/Prism/Runtime/Session/Control.hpp) | 会话的控制句柄。可以提交取消、关闭动作，并持有子任务登记的入口。 |
| [`SessionRegistry`](../../Include/Prism/Runtime/Session/Registry.hpp) | 会话快照和控制句柄的登记处，从这里找可查询的会话、身份和控制入口。 |
| [`ActiveTransports`](../../Include/Prism/Runtime/ActiveTransports.hpp) | 会话的实际传输资源及其读写视图。`Finalize()` 关闭并排空登记的 owner。 |
| [`TaskRegistry`](../../Include/Prism/Lifecycle/Task/Registry.hpp) | 管一个作用域的任务登记、取消和等待任务退出。socket 的最终关闭由持有它的会话或载体执行。 |
| [`CarrierActivity`](../../Include/Prism/Contract/Io/CarrierActivity.hpp) / [`BindingLifetime`](../../Include/Prism/Protocols/Common/BindingLifetime.hpp) | 分别看载体层的活动 I/O 退出，以及协议绑定这一层的接入和排空。 |
| [`AccountLease`](../../Include/Prism/Account/Lease.hpp) | 某个账户的活动准入凭据。协议认证后移交给数据面，使用结束后归还。 |

进程级关闭从 `ShutdownRuntime()` 开始，协调入口、协议绑定、worker 和管理服务。单条 TCP 会话的关闭从 `Session::Run()` 返回前的收尾代码开始，具体 I/O 退出再沿 `ActiveTransports` 或协议 owner 追。 [进程停机](../../Src/Prism/Application/Shutdown/Detail/Shutdown.hpp) · [会话关闭](../../Src/Prism/Runtime/Session/Session.cpp) · [所有权与异步生命周期](Ownership.md)

## 从重构前的名字找实现

| 以前的位置或名字 | 当前入口 |
| --- | --- |
| `Runtime/SessionRecognitionAdmission.cpp` | [`Runtime/Session/Recognition/Admission.cpp`](../../Src/Prism/Runtime/Session/Recognition/Admission.cpp) |
| `Runtime/SessionDataPlaneRelay.cpp` | [`Runtime/Session/DataPlane/Relay.cpp`](../../Src/Prism/Runtime/Session/DataPlane/Relay.cpp) |
| `Runtime/SessionClosePolicy.cpp` | [`Runtime/Session/Close/Policy.cpp`](../../Src/Prism/Runtime/Session/Close/Policy.cpp) |
| `Composition/Provider/ProviderInstancePreparation.cpp` | [`Composition/Provider/Instance/Preparation.cpp`](../../Src/Prism/Composition/Provider/Instance/Preparation.cpp) |
| SOCKS5 旧 `Socks5.hpp` 内联的 `Accept()`、`Connect()` | [`Src/Prism/Protocols/Socks5/Socks5.cpp`](../../Src/Prism/Protocols/Socks5/Socks5.cpp)。[`ConnHandshake`](../../Include/Prism/Protocols/Socks5/ConnHandshake.hpp) 仍是头文件中的模板实现。 |
