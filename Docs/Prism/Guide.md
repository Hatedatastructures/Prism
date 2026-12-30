# Prism 源码导读

追一条 TCP 连接时，从 [`Session::RunCore()`](../../Src/Prism/Runtime/Session/Session.cpp) 进入。它先等待 `RecognitionAdmit::Run()` 选中并调用协议处理器，再通过 `DataRelay::Run()` 运行协议交出的数据面。遇到陌生的类型名，可以在本文搜索类名，再打开对应的实现。

## 模块依赖

`Include/Prism/` 放公开接口和模板实现，`Src/Prism/` 放编译单元和私有头。下图的箭头从使用者指向被依赖模块，展示与接入和转发相关的主要 CMake 依赖。 [链接声明](../../Src/Prism/CMake/PrismLinks.cmake) · [模块职责](../Design.md)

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

运行时，`Runtime` 通过 `Contract::StreamFactory` 调用具体协议。这个对象由 `Composition` 创建，再由 `Application` 随入口的识别规则装进去。UDP/QUIC 入口同样通过传入的契约对象调用协议工厂。源码中常见的 `Net::` 是 `boost::asio` 的命名空间别名。Prism 自己的 DNS、拨号和转发实现在 `Prism::Network`。 [TCP 工厂接口](../../Include/Prism/Contracts/Plane/StreamFactory.hpp) · [QUIC 工厂接口](../../Include/Prism/Contracts/Transport/QuicConnection.hpp) · [拨号实现](../../Src/Prism/Network/Dialer.cpp)

## 启动时建立协议绑定

`main() → App::Run() → App::Start()`。启动先加载并校验配置，创建账户、DNS 和 worker 等服务，再准备协议和承载。`ProtocolServices::Bind()` 调用 `BuildProviderCatalog()` 得到协议实例，调用 `MakeTcpProfiles()` 为每个 TCP 监听器创建识别规则和工厂解析函数。初始运行快照发布后才启动监听器。 [进程入口](../../Src/Prism/Application/PrismMain.cpp) · [启动事务](../../Src/Prism/Application/Startup/Start.cpp) · [装配协议](../../Src/Prism/Application/Startup/Prep/Protocol.hpp) · [发布并启动入口](../../Src/Prism/Application/Startup/Plan/Boundary.hpp)

| 类型 | 负责什么 |
| --- | --- |
| [`App::AppState`](../../Src/Prism/Application/Startup/State.hpp) | `App::Start()` 创建的进程级运行状态，持有控制事件循环、运行时、入口和管理服务。 |
| [`ConfigGen`](../../Include/Prism/Application/Configuration/Model/Generation.hpp) | 一次校验完成的配置，含代次 ID 和能力。服务准备阶段可以按 `SecretRef` 取已解析的秘密值。 |
| [`RunGenSnap`](../../Include/Prism/Application/RunSnapshot.hpp) | 同一代的配置、账户和实际运行服务。其服务图包含协议绑定、worker 会话服务和数据报入口选择。 |
| [`GenPublish`](../../Include/Prism/Runtime/Control/GenerationPublish.hpp) | 发布当前快照。监听器接入时取得当前代次，账户准入与代次一起发布。 |
| [`GenerationPin` 和 `GenerationUseLease`](../../Include/Prism/Infra/Support/Lifetime.hpp) | `Pin` 持有快照引用。`UseLease` 登记一次活跃使用，旧服务在使用者结束后才能退休。 |
| [`PreparedCatalog` 和 `FrozenCatalog`](../../Include/Prism/Application/Composition/Provider/Catalog.hpp) | `Compile()` 产生准备好的类型化协议材料。`Freeze()` 将这些材料移入一次性的绑定事务，`Bind()` 消费它们并创建运行对象。 |
| [`BoundCatalog`](../../Include/Prism/Application/Composition/Provider/BoundCatalog.hpp) | 已完成装配的协议和 mux 绑定的目录。组装候选时按协议实例 ID 取绑定，关闭代次时由它发起对应的 `Close/Drain`。 |
| [`CandidateBinding`](../../Include/Prism/Application/Composition/Recognition/CandidateModel.hpp) | 一项识别候选，由候选描述和可调用的 `StreamFactory` 组成。 |
| [`ListenerRecognitionBinding`](../../Include/Prism/Runtime/Session/Services.hpp) | 一对供入口使用的值，`Profile` 保存识别规则，`ResolveCandidate` 将选中的 `CandidateId` 映射到工厂。 |

以 SOCKS5 为例，`PrepareTcp()` 把该实例的 TCP/UDP 开关和认证服务交给 `Socks5::Prepare()`，`FrozenCatalog::BindInstance()` 调用 `Socks5::Bind()`。生成入口候选时，`WithAdmission()` 可以为这条 binding 派生 UDP/mux 策略，同时共享原来的 `BindingState`。所以沿指针追踪时，候选里的 `Binding` 可以与目录里的对象不同，底下的协议材料和生命周期仍由同一份状态持有。 [准备 SOCKS5](../../Src/Prism/Application/Composition/InstancePrepare.cpp) · [实例绑定](../../Src/Prism/Application/Composition/Provider/Catalog.cpp) · [候选组装](../../Src/Prism/Application/Composition/Recognition/CandidateFactory.cpp) · [共享状态](../../Src/Prism/Protocols/Proxy/Socks5/Binding.cpp)

## 一条普通 TCP 连接

[WorkGroup::ListenerCursor](../../Src/Prism/Runtime/WorkGroup.cpp) 为每个 TCP 监听器分配错开的起点，之后各端口独立轮转。Windows 每个端口并发预挂 16 个接收请求，分开轮转可以避免各端口的同一接收位置总是选中同一个线程。多线程时先检查轮到的线程，有排队或活跃准入时再比较另一个可接收线程。排空的线程不再作为新目标。等待 accept 时目标可能变化，监听器在真正交接前复核。选中只决定执行域，代次和准入回执仍在 [AdmitOwner](../../Src/Prism/Runtime/Control/AdmissionOwner.cpp) 校验。只有一个工作线程时直接使用它。

会话工厂显式返回 `ResourceUnavailable` 时，监听器关闭这条连接，排空后归还额度，继续接受下一条连接。工厂返回其他错误或抛出异常时，监听器将错误交给 `OnFailure`。应用用此回调发起停机。

仓库默认配置的 `tcp-main` 使用 `Configured` 识别，启用的 `binding-socks5` 引用 `protocol-socks5`。这个入口没有指定候选 ID，`ProfileBuilder` 会选用唯一的候选。 [默认配置](../../Include/Prism/Application/Configuration/Prism.json) · [候选选择](../../Src/Prism/Application/Composition/Recognition/ProfileBuilder.cpp)

```text
TcpListen::AcceptLoop
  → 保存当前配置快照，投递给 Worker
  → TcpListen::StartSession
      → SessionFactoryRunner 创建 Runtime::Session
  → Session::RunCore
      → RecognitionAdmit::Run
          → 识别候选 → ResolveFactory → StreamFactory::Accept
          → Socks5::Binding::Accept → AcceptPrepared
          → 将 ProtocolDataPlane 交回 Session
      → DataRelay::Run
          → 普通流拨号、应答、转发，或运行数据报 / mux session
```

[接入与派发](../../Src/Prism/Runtime/Network/TcpListener.cpp) · [创建 Session](../../Src/Prism/Application/Startup/Prep/BoundServices.hpp) · [协议接入](../../Src/Prism/Runtime/Session/Lifecycle/Admission.cpp) · [执行数据面](../../Src/Prism/Runtime/Session/DataRelay.cpp)

| 类型或符号 | 怎么沿它读下去 |
| --- | --- |
| [`Runtime::Process`](../../Include/Prism/Runtime/Process.hpp) | 进程内的运行时 owner，持有 worker 组和共享运行资源。 |
| [`WorkGroup`](../../Include/Prism/Runtime/WorkGroup.hpp) / [`Worker`](../../Include/Prism/Runtime/Worker.hpp) | 组负责定位 worker 和投递工作。单个 worker 提供执行域、根任务表和转发缓冲池。 |
| [`TcpListen`](../../Src/Prism/Runtime/Network/TcpListener.cpp) / [`TcpRes`](../../Include/Prism/Runtime/Network/TcpResources.hpp) | 监听器接收连接并派发。资源对象保存共享的 TCP 连接额度与会话注册表。 |
| [`SessionFactoryRunner`](../../Src/Prism/Application/Startup/Prep/BoundServices.hpp) | `App` 装给 TCP listener 的创建回调。从连接固定的快照里取对应 worker 服务，再用 `ListenerId` 选取 `Profile` 和 resolver，最后构造 `Session`。 |
| [`SessionServices`](../../Include/Prism/Runtime/Session/Services.hpp) / [`RunContext`](../../Src/Prism/Runtime/Session/RunContext.hpp) | 前者是创建会话时装入的依赖，包括识别、拨号和缓冲资源。后者是 `PrismRuntime` 的私有工作状态。`RunCore()` 初始化源地址、填充配置和流量收集器，协议接入交付目标、账户及数据面。 |
| [`Session`](../../Src/Prism/Runtime/Session/Session.cpp) | 一条通用 TCP 会话的执行入口。`RunCore()` 跑协议接入和数据面，`Run()` 收尾并等待相关资源退出。 |
| [`Profile`](../../Include/Prism/Runtime/Recognition/Profile/Profile.hpp) / [`ProbeBuf`](../../Include/Prism/Runtime/Recognition/ProbeBuffer.hpp) | `Profile` 持有已编译的识别候选和选择规则。`ProbeBuf` 持有识别阶段读到的字节，方便后续候选继续消费。 |
| [`StreamFactory`](../../Include/Prism/Contracts/Plane/StreamFactory.hpp) | 具体协议的接入接口。`Accept()` 收到已接入的传输及请求上下文，返回 `AcceptOutcome`。在 IDE 里沿这个虚调用找实现时，用 `ResolveFactory()` 得到的候选作为线索。 |
| [`InboundAdmission`](../../Include/Prism/Contracts/Ingress/InboundAdmission.hpp) | 握手期间登记入站资源。`Admit()` 校验并移交结果，`Reject()` 保留失败首因并安排关闭、排空。 |
| [`ProtocolDataPlane`](../../Include/Prism/Contracts/Plane/DataPlane.hpp) | 协议接入的成功结果。它可以携带目标、账户租约及拨号后应答回调。`Root` 的三个分支分别是普通流、数据报会话和 mux 根会话。 |

多个内层候选共用一个 TLS 承载时，`ProfileBuilder` 可以组装一层 `InnerProtocolFactory`。外层接入后，这个工厂在解包后的流上选中并调用内层协议。查这种组合从 `MakeInnerProtocolDispatch()` 开始。 [外层候选构造](../../Src/Prism/Application/Composition/Recognition/ProfileBuilder.cpp) · [内层接入](../../Src/Prism/Runtime/Recognition/InnerRoute.cpp)

内层探测当前最多保留 64 KiB，每次读取窗口为 2 KiB，并执行 5 秒总截止时间、单候选拒绝缓存与 32 次准备试探预算上限。预读终态保留原始领域码与 Native，并随已读取前缀交付。

### 进入 SOCKS5 模块之后

`Binding::Accept()` 是对 `StreamFactory` 的实现。它先准备 `InboundAdmission`，再由 `AcceptPrepared()` 拿到绑定策略和认证服务，进入同模块的自由函数 `Socks5::Accept()`。自由函数为这一条连接创建 `Conn`，调用 `ConnHs::ReadHandshake()` 并返回解析出的请求和连接。 [协议入口](../../Src/Prism/Protocols/Proxy/Socks5/Binding.cpp) · [连接创建](../../Src/Prism/Protocols/Proxy/Socks5/Socks5.cpp)

`BindingState` 保存同一协议实例可共享的材料与 `BindLifecycle`。`Conn` 则是每条连接自己的传输包装，持有 `ConnIo`、`ConnAuth`、`ConnHs`。查认证服务的调用看 `ConnAuth::UserpassAuth()`，查握手读取顺序看 `ConnHs::ReadHandshake()`，查预读保留和读取终态看 `ConnIo::ReadExact()`。 [绑定状态](../../Include/Prism/Protocols/Proxy/Socks5/Binding.hpp) · [连接包装](../../Include/Prism/Protocols/Proxy/Socks5/Session/Session.hpp) · [认证](../../Include/Prism/Protocols/Proxy/Socks5/Session/Auth.hpp) · [握手](../../Include/Prism/Protocols/Proxy/Socks5/Session/Handshake.hpp) · [连接 I/O](../../Include/Prism/Protocols/Proxy/Socks5/Session/Io.hpp)

服务端先读取包含版本和方法列表的 Greeting，选出并回复认证方法；配置启用用户名密码时再执行认证。方法协商及所需认证完成后读取代理请求，成功应答可以延迟到拨号结果确定之后发送。

回到 `Binding::CompleteAccepted()` 可以看到具体交接。普通 CONNECT 返回 `StreamDataPlane` 和 `PostDial`，后者接收拨号结果并编码 SOCKS5 应答。`UDP ASSOCIATE` 交付 `UdpAssoc`，已配置 mux 的分支交付 mux 根会话。 [命令分支](../../Src/Prism/Protocols/Proxy/Socks5/Binding.cpp)

### VLESS 请求头

VLESS 请求先写入一字节版本、16 字节用户 UUID、一字节附加信息长度、对应的附加信息，再写一字节命令。TCP 和 UDP 命令后面依次是两字节网络序端口、地址类型和地址；域名地址带一字节长度。Mux 命令在命令字节后结束请求头，解析结果使用占位目标。 [请求解析](../../Src/Prism/Protocols/Proxy/Vless/Wire.cpp) · [请求类型](../../Include/Prism/Protocols/Proxy/Vless/Types.hpp)

### 同一个 TCP socket 的包装链

以默认 SOCKS5 TCP 入口为例。识别阶段保留了预读字节时，装好 `Conn` 后，可以沿普通读写接口看到下面的入站链。箭头表示一次读取需要继续向下转发时走的方向。`ConnIo` 或 `PreviewIo` 还有可用的缓存字节时，这次读可以在当前层完成。

```mermaid
flowchart TD
    C["Socks5::Conn<br/>通过成员 ConnIo 读写"] --> B["BoundTransport<br/>登记并转发 I/O"]
    B --> P["PreviewIo<br/>先交付识别时的预读"]
    P --> R["Reliable<br/>驱动 TCP socket"]
    R --> S["TCP socket"]
```

| 包装 | 谁加上它 | 多做了什么 |
| --- | --- | --- |
| [`Reliable`](../../Src/Prism/Network/Transport/Reliable.cpp) | [`AdmitOwner::Prepare()`](../../Src/Prism/Runtime/Control/AdmissionOwner.cpp) | 把接收后的 socket 接入通用传输接口，实际调用 `async_read_some()`。 |
| [`PreviewIo`](../../Src/Prism/Network/Transport/Stream/PreviewIo.cpp) | [`ProbeBuf::Replay()`](../../Src/Prism/Runtime/Recognition/ProbeBuffer.cpp) | 保存通用识别阶段已读的前缀或终态。下一层接手时先收到这部分字节，再从原传输继续读。 |
| [`BoundTransport`](../../Include/Prism/Protocols/Common/Provider/BindLifecycle.hpp) | [`Socks5::Binding::AcceptPrepared()`](../../Src/Prism/Protocols/Proxy/Socks5/Binding.cpp) | 通过 `BindLifecycle::Activity` 取得原载体，在每次读写期间持有活动预约。关闭绑定时可以等待这批 I/O 退出。 |
| [`Socks5::Conn`](../../Include/Prism/Protocols/Proxy/Socks5/Session/Session.hpp) | [`Socks5::Accept()`](../../Src/Prism/Protocols/Proxy/Socks5/Socks5.cpp) | 管这条连接的协议状态。成员 `ConnIo` 保留 SOCKS5 握手过程中多读到的字节，后续读写继续向内转发。 |

`IoTransport::ReadSome()` 是基类前门，登记操作后会调用实际对象的虚函数 `StartRead()`。调试这个栈时，先看实际类型的 `StartRead()`，再沿 `NextLayer()` 找它持有的内层。`ProbeBuf::Replay()` 在这条路径创建的是 `PreviewIo`，函数名是重放预读字节的动作。 [读操作派发](../../Src/Prism/Network/Transport/IoTransport.cpp) · [预读交接](../../Src/Prism/Runtime/Recognition/ProbeBuffer.cpp)

附近还有几个专门管理交接的对象。`InboundAdmission` 负责握手期间资源的登记、移交和拒绝清理，`ProtocolDataPlane` 负责携带握手结果。`ActTrans` 登记会话的实际资源，并返回带保活预约的别名指针。这个指针的 `get()` 仍指向原来的传输对象，读写时入口仍是它的 `ReadSome()`。 [握手资源交接](../../Include/Prism/Contracts/Ingress/InboundAdmission.hpp) · [结果类型](../../Include/Prism/Contracts/Plane/DataPlane.hpp) · [创建传输视图](../../Src/Prism/Runtime/Network/ActiveTransport.cpp)

## TCP 出站与传输对象

`DataRelay::RunStream()` 使用 `SessionServices::Dial` 拨号。该服务通过 `WorkerDial` 进入 `Dialer`，查询 DNS 并连接目标。Runtime 把 `DialStream`、协议装饰动作和一次性应答交给 `Network::Relay::Run()`。Net 准备并登记出站载体，在入站执行域交付回复，等回复的操作回调退栈后再预约转发。 [会话数据面](../../Src/Prism/Runtime/Session/DataRelay.cpp) · [拨号交付类型](../../Include/Prism/Network/Dialer/Stream.hpp) · [DNS 与拨号](../../Src/Prism/Network/Dialer.cpp)

[解析器](../../Src/Prism/Network/Dns/ResolverState.cpp)先在调用方检查数值地址、冻结规则和共享缓存。未命中时进入串行执行域，复查存活状态和缓存。规范化或别名改变了名称时，再按新名称检查字面量和规则。[合并器](../../Include/Prism/Network/Dns/Coalescer.hpp)只为新查询创建拥有型键。最后一位等待者退出时可立即移除已发布的查询，重复清理不会影响后来发起的同名查询。

[UDP 上游传输](../../Src/Prism/Network/Dns/Detail/Upstream/PacketLink.hpp)收包后关闭单次套接字。[单上游查询](../../Src/Prism/Network/Dns/Detail/Resolve/QueryExec.hpp)确认应答匹配且被截断后，按原截止时刻继续 TCP 查询。

`Network::Relay::Run()` 经 `RelaySession` 对实际载体链进行预约；满足移交条件时由 `RelayLane` 驱动两端字节流，并在真实退栈后归还预约。原生出站且两端无 TLS 时，准备失败可归还未提交预约并回退通用双泵；已提交的流在关闭与退休完成前保持 owner。 [载体链预约](../../Src/Prism/Network/Transport/Relay/Session.cpp) · [唯一转发入口](../../Src/Prism/Network/Relay.cpp)

TLS 连接从 `Encrypted::Activate()` 进入独占数据面。`PrefixIo` 保存已移交的明文前缀和粘滞终态，底层读、写和半关闭在 TLS 流自己的执行域推进。 [TLS 激活](../../Src/Prism/Network/Transport/Encrypted.cpp) · [前缀交付](../../Src/Prism/Network/Transport/Stream/PrefixIo.cpp)

| 类型 | 持有或操作什么 |
| --- | --- |
| [`IoTransport`](../../Include/Prism/Network/Transport/IoTransport.hpp) / `SharedIoTransport` | 异步传输接口及其共享引用，提供读写、取消、写半关闭和关闭等操作。协议握手阶段沿这个接口工作。 |
| [`Reliable`](../../Include/Prism/Network/Transport/Reliable.hpp) | 以 TCP socket 实现 `IoTransport`。上面可以继续包协议自己的传输层，例如 `Socks5::Conn`。 |
| [`PreviewIo`](../../Include/Prism/Network/Transport/Stream/PreviewIo.hpp) | 让下一层先读到预读前缀，再继续读底层传输。`ProbeBuf::Replay()` 在有预读或读取终态时创建它。 |
| [`ByteStream`](../../Include/Prism/Network/Transport/Stream/ByteStream.hpp) / [`TcpStream`](../../Include/Prism/Network/Transport/Stream/TcpStream.hpp) | 单 owner 字节流接口与 TCP 实现，供连接字节泵驱动。 |
| [`RelaySession`](../../Include/Prism/Network/Transport/Relay/Session.hpp) | 在载体的原执行域预约并借用可直接读取或移交的载体链，保留预读和收尾所需的状态。 |
| [`RelaySessionRetirement`](../../Src/Prism/Network/Transport/Relay/SessionRetire/Retirement.cpp) | 持有原生转发预约，在原 worker 确认关闭和归还。worker 暂停时由 `CloseStore` 保留，恢复后在原执行域重试。 |
| [`RelayLane`](../../Include/Prism/Network/Transport/Relay/Lane.hpp) | 驱动一条连接的两个方向各自读写，维护缓冲、空闲超时、写半关闭以及退出等待。 |
| [`BytePool`](../../Include/Prism/Infra/Memory/Pool/Bytes.hpp) / [`BufferPool`](../../Include/Prism/Network/Transport/Relay/BufferPool.hpp) | 进程内共享的字节资源与 worker 上的转发缓冲租约。查 worker 如何取得它们，见 [Worker 构造](../../Src/Prism/Runtime/Worker.cpp)。 |

## UDP 与 QUIC 入口

配置了 UDP 或 QUIC 入口时，`Boundary::DatagramListener` 从 UDP socket 收包，`DatagramClassifier` 做入口分类，`DatagramDispatch` 将包转给相应处理者。应用将当前代次的 `DatagramSelect` 交给 dispatcher，供新接入选择使用。已经建立的 QUIC 连接由连接表定位。 [启动数据报入口](../../Src/Prism/Application/Startup/Prep/BoundServices.hpp) · [分发顺序](../../Src/Prism/Network/Packet/Dispatch.cpp)

TCP 会话在入站准入结束时报告认证结果。QUIC Registry 在接纳新连接时把源地址守卫的观察回调交给协议 owner，Hysteria2 和 TUIC 在完成传输握手后报告凭据校验结果。多包 Initial 重组条目保留原始 UDP 对端和准入租约，连接接纳后由关闭 owner 保留租约至排空。 [源 IP 守卫](../../Include/Prism/Infra/Support/IngressGuard.hpp)

| 类型 | 对应的职责 |
| --- | --- |
| [`DatagramSelect`](../../Include/Prism/Contracts/Packet/Select.hpp) | 将同一运行代次的原生 UDP 绑定和 QUIC 绑定作为一次选择交给入口。 |
| [`QuicGateway`](../../Include/Prism/Network/Boundary/QuicGateway.hpp) | 提供入口就绪状态和共用的 QUIC 准入预算，也有显式一对一入口。生产连接的 CID/peer 映射由 `QuicRegistry` 持有。 |
| [`QuicRegistry`](../../Include/Prism/Network/Boundary/QuicRegistry.hpp) | 按连接 ID 等信息定位已有连接。新连接准入时通过对应的 `QuicConnectionFactory` 创建连接 owner，再登记路由和关闭回执。 [准入实现](../../Src/Prism/Network/Boundary/Quic/Admission.cpp) |
| [`Socks5::UdpAssoc`](../../Src/Prism/Protocols/Proxy/Socks5/Packet/Association.cpp) | 走 TCP `UDP ASSOCIATE` 创建的协议会话。它绑定关联专用的 UDP 端口，通过控制连接回复地址，随后处理 SOCKS5 数据报及控制连接退出。 [端口绑定](../../Src/Prism/Protocols/Proxy/Socks5/Packet/AssociationGate.cpp) |
| [`AssocFactory`](../../Src/Prism/Network/Packet/AssociationFactory.cpp) | Net 创建协议持有的 UDP 出站关联。关联负责向数值目标发送、接收允许来源的回包，并在关闭时确认已接纳操作退出。 |

多协议共用 QUIC 入口时，`QuicRegistry` 在监听执行域按创建顺序回收超过五秒的多包暂存。新接纳和[应用维护](../../Src/Prism/Application/Shutdown/Shutdown.hpp)都可以触发检查。维护定时器以 500 毫秒为间隔，实际回收还取决于控制线程和监听执行器的调度。排空与关闭会[清空余下记录](../../Src/Prism/Network/Boundary/Quic/Registry.cpp)。

## 管理、重载与关闭

管理入口由 [`Operations::Controller`](../../Include/Prism/Application/Admin/Controller.hpp) 持有独立管理线程、`HttpServer` 和 `Router`。`HttpServer` 管理 HTTP listener 与连接，`Router` 将类型化查询或命令交给启动时装入的 handler。实际读取 Runtime 状态、执行配置重载等操作由 `Application` 的 handler 完成。 [HTTP listener](../../Include/Prism/Application/Admin/Http/Server.hpp) · [路由接口](../../Include/Prism/Application/Admin/Http/Router.hpp) · [Application 装入的 handler](../../Src/Prism/Application/Commands/Startup.hpp)

[管理审计回调](../../Src/Prism/Application/Startup/Tasks/Operations.cpp)在管理线程从发布器读取当时的代次标识，把脱敏事件按值投递到控制线程。控制线程补全进程标识并写入事件环。若停机已经清空发布器，只有控制线程可以读取最后的配置代次。

管理服务启动和配置发布时，[管理查询](../../Src/Prism/Application/Commands/Query/Admin.cpp) 为当前代次配置账户、工作线程、协议和端口的索引。[控制线程的历史采样](../../Src/Prism/Runtime/HistoryGather.cpp) 只处理已消费的数值观察，按资源与指标建立有界时间桶。常驻流量计数器使用各精度共用的采样时段，历史只为实际观察到的增量保留资源记录。淘汰时连同对应时段一起移除。延迟按原桶索引采样，归档只存放首尾非空桶间的计数、真实最大值和超范围样本数。批量读取保持请求顺序。参见[查询实现](../../Src/Prism/Application/Commands/Query/Readings.cpp)和[响应编码](../../Src/Prism/Application/Admin/Routes/Json/Readings.cpp)。

[会话](../../Src/Prism/Runtime/Session/Session.cpp) 在移交根租约前解析账户预算。无限制的流仍可选用原生中继。受限流按每次写入授权和结算，数据报按整包授权，未使用的许可随对象释放返还。[账户预算](../../Src/Prism/Account/Policy/TransferBudget.cpp) 负责跨线程的信用和限速，持久账本在[存储执行域](../../Src/Prism/Application/Storage/Store/SqliteUsage.cpp)上读写。流量观察和额度授权独立，统计队列丢失不会增加账户信用。

管理操作列表按 ID 降序分页。查询在控制 executor 上按写入顺序遍历一次保留事件，记录每个操作最后一个事件的位置和最近一次受理的时间，只为请求页构造拥有数据的快照。整个读取同步完成，事件引用在返回前结束借用。操作状态按写入顺序更新，时间戳可以重复或倒退。 [操作查询](../../Src/Prism/Application/Commands/Query/Admin.cpp) · [事件环借用约定](../../Include/Prism/Telemetry/Statistics/EventRing.hpp)

热重载先准备候选配置和服务图，再发布新一代快照。运行中的 TCP 会话保持自己取得的快照。应用通过使用租约和退役流程，等待旧代次的资源退出。worker 数量和 listener 地址等变更由重启策略判定。 [发布事务](../../Src/Prism/Application/Reload/PublishTransaction.hpp) · [代次回收](../../Src/Prism/Application/Shutdown/Drain/GenerationRetirement.hpp) · [重启字段判定](../../Src/Prism/Application/RestartPolicy.cpp)

| 类型或符号 | 看关闭问题时找什么 |
| --- | --- |
| [`SessionControl`](../../Include/Prism/Runtime/Session/Lifecycle/Controller.hpp) | 会话的控制句柄。可以提交取消、关闭动作，并持有子任务登记的入口。 |
| [`SessionRegistry`](../../Include/Prism/Runtime/Session/Lifecycle/Registry.hpp) | 会话快照和控制句柄的登记处，从这里找可查询的会话、身份和控制入口。 |
| [`ActTrans`](../../Include/Prism/Runtime/Network/ActiveTransport.hpp) | 会话的实际传输资源及其读写视图。`Finalize()` 关闭并排空登记的 owner。 |
| [`TaskRegistry`](../../Include/Prism/Infra/Lifecycle/TaskRegistry.hpp) | 管一个作用域的任务登记、取消和等待任务退出。socket 的最终关闭由持有它的会话或载体执行。 |
| [`TransportAction`](../../Include/Prism/Contracts/Io/TransportAction.hpp) / [`BindLifecycle`](../../Include/Prism/Protocols/Common/Provider/BindLifecycle.hpp) | 分别看载体层的活动 I/O 退出，以及协议绑定这一层的接入和排空。 |
| [`AccountLease`](../../Include/Prism/Account/Auth/Lease.hpp) | 某个账户的活动准入凭据。协议认证后移交给数据面，使用结束后归还。 |

进程级关闭从 `ShutdownRuntime()` 开始，协调入口、协议绑定、worker 和管理服务。单条 TCP 会话的关闭从 `Session::Run()` 返回前的收尾代码开始，具体 I/O 退出再沿 `ActTrans` 或协议 owner 追。 [进程停机](../../Src/Prism/Application/Shutdown/Shutdown.hpp) · [会话关闭](../../Src/Prism/Runtime/Session/Session.cpp) · [所有权与异步生命周期](../Standards/Ownership.md)

排查单个工作线程的排空时，从 [WorkGroup::DrainWorker](../../Src/Prism/Runtime/WorkGroup.cpp) 跟到 [Worker::Shutdown](../../Src/Prism/Runtime/Worker.cpp)。控制线程等待工作线程交回结果。进程级停机和启动回滚都在[发布关闭回执](../../Src/Prism/Application/Shutdown/Coordinator/StopRun.hpp)前[取消等待并注销信号](../../Src/Prism/Application/Shutdown/Coordinator/RunResource.hpp)。

### 按连接和执行线程回收资源

[H2Mux 读循环](../../Src/Prism/Protocols/Multiplex/H2Mux/Server.cpp) 记录连接终态。[根会话](../../Src/Prism/Protocols/Multiplex/RootLife.cpp) 等待实际退休后再交付本次运行结果。[关闭存储](../../Src/Prism/Infra/Executor/CloseStore.cpp) 查询失败保活对象时只读退休标记，实际释放由[应用状态](../../Src/Prism/Application/Startup/State.cpp)发起。

[内存维护](../../Src/Prism/Application/Shutdown/Shutdown.hpp) 在控制线程按预算回收空闲字节段，并由各 [worker](../../Src/Prism/Runtime/Worker.cpp) 归还本地中继缓存和空闲 PMR 池。[Windows 分配器](../../Src/Prism/Application/FastAllocator.cpp) 在原分配线程合并远端归还，32 KiB 页全部空闲后可以撤销提交。Windows 可执行程序的[清单](../../Src/Prism/Application/Prism.manifest)为支持分段堆的系统启用此选项。

## 从重构前的名字找实现

| 以前的位置或名字 | 当前入口 |
| --- | --- |
| `Runtime/RecognitionAdmit.cpp` | [`Runtime/Session/Lifecycle/Admission.cpp`](../../Src/Prism/Runtime/Session/Lifecycle/Admission.cpp) |
| `Runtime/DataRelay.cpp` | [`Runtime/Session/DataRelay.cpp`](../../Src/Prism/Runtime/Session/DataRelay.cpp) |
| `Runtime/CloseRule.cpp` | [`Runtime/Session/Lifecycle/CloseRule.cpp`](../../Src/Prism/Runtime/Session/Lifecycle/CloseRule.cpp) |
| `Composition/Provider/ProviderInstancePreparation.cpp` | [`Application/Composition/InstancePrepare.cpp`](../../Src/Prism/Application/Composition/InstancePrepare.cpp) |
| SOCKS5 旧 `Socks5.hpp` 内联的 `Accept()`、`Connect()` | [`Src/Prism/Protocols/Proxy/Socks5/Socks5.cpp`](../../Src/Prism/Protocols/Proxy/Socks5/Socks5.cpp)。[`ConnHs`](../../Include/Prism/Protocols/Proxy/Socks5/Session/Handshake.hpp) 仍是头文件中的模板实现。 |
