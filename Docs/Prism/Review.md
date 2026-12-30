# Prism 调用链、资源回收与部署核查

本次审查以 `main` 的 `66dfd0f4` 为基线。下文的“现版”指该基线上包含本次修改的工作树。范围包括 Windows Release 构建、应用装配、进程与会话生命周期、DNS、TCP、UDP、QUIC 和管理面的本地验证。没有生产主机的监听清单、防火墙规则、转发配置或外部客户端结果，无法据此确认线上端口可达性或给出公网安全保证。

## 先看结论

回归用例在旧代码上观察到四处具体差异。单个工作线程排空时，根任务注册表的统计对象在发起排空的线程上释放。启动回滚已报告资源清理完成时，仍保留进程信号注册。TCP 首方向空读结束后，反向首写仍持有两份初始缓冲。单次 DNS UDP 收包结束后，传输对象仍保留打开的套接字。现版分别检查释放线程、取消回执、缓冲租约数和句柄状态。

另外修正了管理审计读取配置代次的线程归属、DNS 查询索引的滞留和 QUIC 入口空闲时的暂存回收。对这三项，证据来自所有权检查和现版行为断言。未观察到由它们导致的生产崩溃、永久泄漏或公网入侵。

**部署判断**　[仓库配置](../../Include/Prism/Application/Configuration/Prism.json)面向本机演示。它配置了 `127.0.0.1:1080` 的 TCP 与 UDP 两个套接字，SOCKS5 绑定只启用 TCP，QUIC 监听列表为空，原生 TLS 和管理服务均关闭。部署到其他机器前应先确定业务入口、更新凭据、选择加密承载，并按实际运行环境核对可达范围。

**性能判断**　[最后一组完整对照](#交付版本的完整对照)中，DNS 合并查询的普通分配次数减少 16.7%，请求分配字节减少 6.3%。四实例的总耗时中位数上升 1.24%。不同批次的速度变化方向不一致，当前能稳定确认的是分配压力降低。连续高负载仍有 Windows 套接字资源不足的记录。

## 调用链和资源责任

| 入口 | 调用顺序与资源归属 | 需要核对的完成条件 |
| --- | --- | --- |
| 启动 | [进程入口](../../Src/Prism/Application/PrismMain.cpp) → [App::Start](../../Src/Prism/Application/Startup/Start.cpp) → [配置代次和端点](../../Src/Prism/Application/Startup/Plan/Generation.hpp) → [启动事务](../../Src/Prism/Application/Startup/StartTransaction.hpp) → [工作线程及监听器](../../Src/Prism/Application/Startup/Plan/Boundary.hpp) → [管理服务和信号](../../Src/Prism/Application/Startup/Tasks/Operations.cpp) | 监听成功后发布就绪状态并提交。未提交的事务走回滚。数据库、工作线程、进程信号和监听资源都需要退出路径。 |
| TCP | [会话](../../Src/Prism/Runtime/Session/Session.cpp) → [协议准入](../../Src/Prism/Runtime/Session/Lifecycle/Admission.cpp) → [DataRelay::RunStream](../../Src/Prism/Runtime/Session/DataRelay.cpp) → [拨号器](../../Src/Prism/Network/Dialer.cpp) → [中继](../../Src/Prism/Network/Relay.cpp) | 识别和协议认证分别完成。写入前取得额度，按实写结算。半关闭只结束一侧写入，活动 I/O 完成后才归还它使用的缓冲。 |
| DNS | [应用装配](../../Src/Prism/Application/Assembly/Network.cpp) → [ResolveOwned](../../Src/Prism/Network/Dns/ResolverState.cpp) → 串行复查缓存 → [合并查询](../../Include/Prism/Network/Dns/Coalescer.hpp) | 调用方执行字面量、冻结规则和共享缓存检查。上游查询由串行执行域管理。发起方发布结果或错误，最后一个等待者退出后移除索引。 |
| UDP 与 QUIC | [接收窗口](../../Src/Prism/Network/Packet/ReceiveWindow.hpp) → [监听器](../../Src/Prism/Network/Packet/Listener.cpp) → [入口装配](../../Src/Prism/Application/Startup/Prep/Packet.hpp) → [QUIC 注册表](../../Src/Prism/Network/Boundary/Quic/Admission.cpp)或普通数据报处理 | 接收槽只在同步交付期间借用。跨包的数据另行持有。注册表持有连接索引和待重组记录，监听器持有套接字，协议实现负责自己的连接。 |
| 重载与管理 | [发布事务](../../Src/Prism/Application/Reload/PublishTransaction.hpp) → 代次发布器 → [管理审计](../../Src/Prism/Application/Startup/Tasks/Operations.cpp) → 控制线程事件环 | 已产生的审计事件保留原代次标识。正在运行的会话按取得的快照继续，旧代次由[退役流程](../../Src/Prism/Application/Shutdown/Drain/GenerationRetirement.hpp)回收。 |
| 停机 | [分阶段排空](../../Src/Prism/Application/Shutdown/Drain/Stage.hpp) → [工作线程组](../../Src/Prism/Runtime/WorkGroup.cpp) → [关闭结果和最终清理](../../Src/Prism/Application/Shutdown/Coordinator/StopRun.hpp) | 先封止准入。取消已请求、任务已退出、线程已回收和最终清理完成是不同状态，超时需保留首个失败。 |

## 关键改动和证据

### 工作线程、信号与审计

1. [单线程排空命令](../../Src/Prism/Application/Commands/Control/Drain.hpp)原先直接等待成员协程，调用方执行器可以继续驱动清理。现版在[目标执行器上启动排空](../../Src/Prism/Runtime/WorkGroup.cpp)，以共享引用保活工作线程。已排空时可读取成功回执，未排空且无法投递时返回 `Blocked`。暴露给调用方的组停止、无效身份和无效代次结果分别由[生命周期测试](../../Test/Property/LifecycleProp.cpp)核对。投递前的可用性检查无法保证其他线程之后不会强行停止执行器。
2. [信号注册](../../Src/Prism/Application/Commands/Startup.hpp)由应用持有。旧版保留应用状态的回滚试验中，`ResourcesFinalized` 已为真，`SignalsArmed` 仍为真，观察到的取消回执为零。现版在发布关闭结果前[取消等待并清除注册](../../Src/Prism/Application/Shutdown/Coordinator/RunResource.hpp)。异常提前退出时，最终清理再检查一次。重复回滚后注册标记为假，测试观察器收到一次取消回执。
3. 旧版管理线程与控制线程分别读取、改写同一个普通配置智能指针。现版管理线程读取原子发布快照，只投递代次标识和事件值。控制线程补全进程信息并写入事件环。两次发布后清空发布器再处理队列，[恢复测试](../../Test/Property/RecoveryProp.cpp)收到代次 1、2 的对应事件，并检查运行时销毁后的回调。此测试验证代次归属，没有使用线程检测器证明并发安全。

### TCP 半关闭

[原生中继](../../Src/Prism/Network/Transport/Relay/Lane.cpp)原先在首方向空 EOF 后撤销了预约，但反向启动时又成对申请。现版只为仍需读取的方向申请初始缓冲，保留整块不足时的分片回退。已交给泵的租约仍由该泵持有。

[回环测试](../../Test/Property/TransportProp.cpp)覆盖预读 EOF、单块池和暂时占满后探测 EOF。反向首写时活动租约由 2 变为 1，反向数据与 EOF 正确，最终租约和池使用字节均归零。按[缓冲池定义](../../Include/Prism/Network/Transport/Relay/BufferPool.hpp)，多占一份整块为 64 KiB，分片为 16 KiB。不同分片可以共享物理块，不能按连接数直接推算进程工作集降幅。

### DNS 持有期与分配

- 旧版等待者或发起方退出时把待清理对象追加到容器，等下一次串行查询或周期维护再处理。现版按已发布、等待者归零、索引仍指向原对象三个条件同步移除，不在退出守卫里扩容。外部持有的结果继续有效，过时的清理请求不会删除同名新查询。使用合并器的代码不再需要 `FlushCleanup()`。
- 查找时使用有界的临时键，只有新建查询才保存拥有型字符串。入表的键视图引用查询对象。原名未变时省去第二次字面量和规则检查，规范化或别名改变名称时保留复查。短地址列表复用已有内置存储，串行缓存复查和出站策略保留。
- [治理测试](../../Test/Property/GovernProp.cpp)检查最长域名、查询类型分离、额满、取消、同名重建、延后释放、别名、尾点、负规则、过滤后地址顺序和关闭后的查询。拨号超时测试保留 25 毫秒期限，使用可取消的候选连接等待，断言超时、取消交付和套接字关闭。旧测试依赖外部路由状态，基线中目标连接提前成功。现版未测内核丢包造成的直连超时。

### DNS 单次 UDP 传输

[查询协程](../../Src/Prism/Network/Dns/Detail/Resolve/QueryExec.hpp)收到有效截断应答时，在同一作用域等待 TCP 查询。旧版 UDP 对象可以跨过这次等待。测试保留[单次传输对象](../../Src/Prism/Network/Dns/Detail/Upstream/PacketLink.hpp)，实际观察到收包成功和接收前到期两条路径返回时 `IsOpen()` 均为真。现版收包完成后先关闭 UDP 套接字，再交付结果。接收失败优先保留原错误，TCP 回退继续共用原截止时刻。

测试中发现，即使客户端仍在等待应答，当前 Windows 环境也允许另一个套接字绑定观察到的源端点。因此改为直接读取传输对象的句柄状态，并另用同端口回环 UDP 和 TCP 验证截断回退能交付正确地址。没有证据表明这一持有期差异引起了下文的 `10055`。

### QUIC 入口暂存

多协议共用入口时，原先主要在后续接纳时检查暂存寿命。[入口表](../../Src/Prism/Network/Boundary/Quic/ConnectionState.hpp)和到期队列的删除时点也不同。现版每条待重组记录对应一个到期节点。交付、容量淘汰、清除或存储失败时同步处理索引与租约。链表节点会增加一次节点分配，换取无需等待队首推进即可移除已完成的记录。未单独测量这个取舍的吞吐影响。

入口仍最多保留 512 条记录，每条最多 8 个包。应用[维护回调](../../Src/Prism/Application/Shutdown/Shutdown.hpp)以 500 毫秒为间隔，向监听执行器投递弱引用任务，清理年龄超过 5 秒的记录。调度延迟会影响实际回收时间。[分片测试](../../Test/Property/QuicNetProp.cpp)通过单调时间参数验证到期前仍占用名额、过期后可重新取得、重复清理、同一标识重用及交错完成后两个活动连接仍有效。未对分配失败做动态注入，也未把调度间隔作为硬时限。

## 公网部署前的核对项

| 事项 | 当前验证 | 上线前的决定 |
| --- | --- | --- |
| 业务监听 | [应用装配测试](../../Test/Prism/Operations/AdminAuth.cpp)使用独立回环端口启动 `App`，确认 TCP 和 UDP 绑定，QUIC 未就绪。`UdpEnabled` 只控制协议绑定。 | 只提供 TCP 时将 `Listeners.Udp` 与 `Listeners.Quic` 都设为空数组。同步核对主机防火墙、容器映射、IPv4 和 IPv6 的实际放行范围。 |
| 身份与传输 | 默认示例为本机用途。[配置与安全回归](../../Test/Property/SecurityProp.cpp)包含非回环凭据限制和 TLS 配置校验。 | 更换演示凭据，通过外部秘密引用注入。远程服务选用加密协议或承载，核对证书信任、主机名和更新流程。 |
| 管理入口 | 默认关闭。启用有效认证后，配置解析接受 `127.0.0.1`、`localhost`、`[::1]`，拒绝通配地址和测试中的非回环主机。真实 IPv4 回环 HTTP 请求未登录时返回 `401` 和 `Cache-Control: no-store`。 | 仅按需启用，保留回环限制。检查反向代理、隧道和端口转发，避免间接发布。限制配置、日志和存储目录的读写权限。 |
| 出站 | `Runtime.AllowPrivateOutbound` 默认为假。[地址策略](../../Src/Prism/Network/AddressPolicy.cpp)、[DNS 与 UDP 装配](../../Src/Prism/Application/Assembly/Network.cpp)和拨号器执行地址检查。现有测试覆盖回环、私网、元数据地址及 IPv4 映射地址。 | 保留默认限制，结合实际业务配置出站防火墙。按部署环境核对解析器、上游服务和内部网络策略。 |
| 资源预算 | 示例设置 4096 个最大连接、每源并发 1024、速率 500、突发 1000、字节池上限 128 MiB。活动连接、队列、数据库、TLS 状态和系统套接字另有开销。 | 按机器内存、句柄上限、共享出口用户规模和业务时延校准。监测准入拒绝、统计丢弃、活动租约和停机耗时。 |

部署与配置步骤见[部署指南](../Tutorial/Deployment.md)和[管理接口说明](../Tutorial/Operations.md)。此次没有修改默认配置、主机防火墙、生产凭据或服务监听范围。

## 验收记录

环境为 Windows 11、i9-13900K、32 个逻辑处理器，使用既有 MinGW Makefiles 构建树、GCC 16.2.0、CMake 4.3.0-rc1 和 C++23 Release。以下版本标识为 SHA-256 前 16 位，便于区分不同阶段的测量。

| 对象 | 基线 | 交付版本 |
| --- | --- | --- |
| Prism 程序 | `77BF3A7E7DE59AAC` | `8CF703A8F36F559B` |
| 示例配置 | `C727FC1E5DB1F37A` | `C727FC1E5DB1F37A` |
| 网络静态库 | `07E3E546580EA69D` | `DDA3FDD1C773BEC0` |
| 最终 DNS 对照程序 | `0B814B0439E8116D` | `D6A583507EB9DABB` |

基线默认构建成功，功能测试 120/121。唯一失败是依赖外部路由状态的拨号超时测试。交付版本共登记 259 个 CTest 条目，其中 134 个属于本次全量功能集。按以下命令构建并执行，最终功能集连续 3 轮全部通过，分别用时 2.36、2.39、2.52 秒。不同类别的测试有重叠，不能把执行次数相加作为独立用例数。

```powershell
cmake --build build --config Release -j 32
ctest --test-dir build -N
ctest --test-dir build --output-on-failure -j 32 -LE 'benchmark|perf|stress|interop'
```

重点回归按下列筛选执行，15 项各 30 次通过。独立进程运行 DNS 取消检查 100 次，均观察到取消、退出和线程停止回执。调整双协议测试之前，全量并行验收曾在测试准备阶段遇到 Windows `10013`。修订后由系统分配回环 UDP 端口，再申请同号 TCP 端口。仅在同号端口已占用或拒绝绑定时重新选择，最多尝试 16 次，失败仍会终止测试。

```powershell
$filter = '(TcpRelayEmptyEof|\.DrainWorker|\.DrainedWorker|RollbackDisarmsSignals|AuditRetainsPublished|DnsFlight|DnsResolverChecks|F18DialerStrictDeadline|OnlyLoopbackEndpoints|ApplicationBindsLoopback|QuicPostQuantumFragmentedAndPerProtocolAccounting|DnsSingleReceiveClosesSocket|DnsTruncatedDatagramFallsBack)'
ctest --test-dir build -R $filter --repeat until-fail:30 --output-on-failure -j 32
.\build\Test\Prism\Performance\DnsPerf.exe --coalescer-cancel
```

### 回环和组件验收

交付版本另按以下筛选串行执行 28 项，全部通过。包括 21 个 `perf`、2 个 `benchmark` 和 5 个功能集内的回环或属性用例。覆盖 UDP 端点和发送、原生 QUIC、三种多路复用根连接、拨号、多线程收发、SOCKS5、DNS 和配置验证。其余性能目标未全部执行。

```powershell
$filter = '^(Perf_Dns|DialerLatencyPerf\..*|Socks5ClientServer\..*|PublicNetPropertyTest\..*|QuicNetPropertyTest\..*|NativeHysteria2Perf\.(SingleRoundMultiStreamUpload|BulkMultiStreamUpload|ExternalIngressBulkMultiStreamUpload)|NativeUdpSendCostPerf\..*|Transport\.BenchThroughputMemory|MuxPerf\.RealRoot(Smux|Yamux|H2Mux)64MiB|Perf_ValidationCompareValidation|UdpReplyEndpointRouteProbe\..*|QuicHighResolutionPumpTimerProbe\..*)$'
ctest --test-dir build -N -R $filter
ctest --test-dir build -V -j 1 -R $filter
```

| 测量 | 交付版本单次结果 | 适用边界 |
| --- | --- | --- |
| [短请求与长流](../../Test/Property/PublicNetProp.cpp) | 64 并发共 512 个短请求全部完成，P99 为 6.586 毫秒，统计丢弃为零。32 条长流共 16 MiB 全部校验通过，池使用量归零。 | 测试服务器与客户端均运行于回环，统计丢弃数不代表公网丢包率。 |
| [混合负载](../../Test/Property/PublicNetProp.cpp) | 16 条长流和 256 个短请求完成，短请求 P99 为 5.476 毫秒。 | 两组回环监听器，长短流分别计数。 |
| [拨号短请求](../../Test/Performance/Misc/NetDialPerf.cpp) | 4096 个样本，P95 为 0.411 毫秒，P99 为 0.529 毫秒。 | 本机 TCP 请求，未经过外部代理客户端。 |
| [SOCKS5](../../Test/Performance/Protocol/Proxy/Baseline/Socks5ClientSrv.cpp) | 100 MiB 传输通过，另一次吞吐测得 237.4 MiB/s。 | 进程内内存流，不能推导网卡或公网吞吐。 |
| [常规 DNS 基准](../../Test/Performance/Dns/Coalesce/DnsPerf.cpp) | 缓存命中 73 纳秒，回答校验 166 纳秒，500 并发回环 4772 QPS。 | 内存操作或本机 UDP 服务，未测生产 DoH 端点。 |

### DNS 对照方法与异常记录

使用[同一测试驱动](../../Test/Performance/Dns/Coalesce/CoalRun.cpp)的目标文件归档 `409BAC73CC362ACB`，只替换链接的网络静态库，其余链接对象和选项保持一致。测量期间不并行构建或运行其他基准。两端均运行 `--coalescer-compare`，核对 `dns-coalescer-v2` 轨迹 `976591120d5172f6`，按实例数分别检查操作数、查询数、应答数、采样结果、组状态及进程退出码。

每个实例每轮执行 2000 组。每组包含 5 次同名解析和 1 次独立解析，期望触发 2 次上游查询。1、2、4 个实例每轮分别完成 12000、24000、48000 次解析。延迟表中的 P99 指先计算每轮组合耗时的 P99，再取各轮结果的中位数。计数包括回环服务和观测开销。普通分配字节是测试窗口内的请求总量，与进程常驻内存、峰值工作集和释放后可用内存的口径不同。

- 最早的原始基准曾以 `0xC0000409` 退出，未取得调用栈。检查到取消预检与停止路径可能重复获取同一退出信号的 future，且旧轮结束通知早于解除活动登记。[基准线程管理](../../Test/Performance/Dns/Coalesce/CoalOwner.cpp)改为共享一次性取得的回执，并在解除登记后通知完成。没有把这处修改认定为原退出的唯一原因。
- 第一次 60 轮对照的中间版本只优化了合并查询，分配次数下降约 10.4%，双实例和四实例的耗时中位数却上升约 14% 和 21%。进一步去除重复解析、减少结果列表分配后，一组完整的 120 轮对照中，三种规模的总耗时中位数分别下降约 0.2%、1.5%、3.8%，单实例 P99 从 819.8 增到 837.4 微秒。
- 另一次运行出现单轮有效而后续汇总无效的记录。原驱动在多组间共享失败标志，现版独立统计每一组，停止失败也计入该组。无效组中止后续轮次，保留失败并令进程以非零状态退出。
- 关闭单次 UDP 句柄的改动之前，一次额外的连续复测在第 7 个进程、4 实例第 3 轮记录到 Windows `10055`。当时完成 44406 次操作，查询和应答均为 14803，低于预期的 16000。整批未作为有效性能数据。事后没有遗留基准进程，事后端点数也无法反映失败瞬间的资源状态。未能定位是套接字、缓冲还是其他系统资源限制，未修改系统参数或加入生产重试。
- 交付版本和原版库再次交错运行 8 个进程。交付版本 4 个进程共 60 轮均有效，第 8 个进程使用原版库，在 4 实例第 2 轮也遇到 `10055`，完成 42660 次操作，查询和应答均为 14221。该批没有完整的四实例对照。两端完整的单、双实例组中，交付版耗时中位数均高约 0.45%，P99 中位数分别高约 9.8% 和 3.4%。这项压力测试仍有不确定性。

### 交付版本的完整对照

另行固定四个进程，顺序为基线、交付版、交付版、基线。每个进程依次执行 1、2、4 个实例，每种规模 5 轮。60 轮全部有效，两个版本每种规模各 10 轮，合计 168 万次解析。表中箭头从基线指向交付版，时间列取中位数。

| 实例 | 每轮总耗时（毫秒） | 总耗时变化 | 每轮 P99（微秒） | 进程 CPU（毫秒） | 普通分配次数 | 请求分配字节 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1138.49 → 1072.82 | −5.77% | 894.55 → 799.50 | 1125.00 → 1085.94 | 192001 → 160001 | 20447821 → 19166041 |
| 2 | 1183.84 → 1173.97 | −0.83% | 868.95 → 849.20 | 2421.88 → 2406.25 | 384001 → 320001 | 40895611 → 38332051 |
| 4 | 1545.62 → 1564.77 | +1.24% | 1002.55 → 1008.10 | 6125.00 → 6164.06 | 768001 → 640001 | 81791191 → 76664071 |

分配次数和字节数在相同规模各轮内一致，对齐分配计数均为零。四实例的单轮总耗时范围为基线 1520.39–1580.96 毫秒、交付版 1541.81–1670.71 毫秒。四实例 P99 中位数上升约 0.55%。实测有波动，未据此作吞吐普遍提升或长期稳定性承诺。上述完整对照与连续高负载记录分别保留。

### 静态核对

17 个改动头文件按所属目标编译参数分别独立包含通过。协程审计报告 `DANGEROUS=0`、`REVIEW=0`。源码契约、头文件归属、目标依赖、Doxygen 详情长度和技能锚点检查通过。可达性报告为 `partial`，13 个测试支持项因归属模糊跳过。通用代码约定检查仍有候选提示，不代表全部风格项清零。

涉及的生产目录、DNS 基准和管理测试目录的 `SyntaxStyle` 检查通过。属性测试目录整体检查退出码为 1，报告 2 个文件超长、5 个函数超长、48 个 lambda 超长和 13 个参数数量问题。逐项对照本次增加或替换的行段，68 个报告位置均未与其相交。未批量改写这些无关代码。

## 证据边界与后续观测

- [受限写入](../../Src/Prism/Network/Relay.cpp)在取得额度后检查关闭状态，[账户预算](../../Src/Prism/Account/Policy/TransferBudget.cpp)有独立的等待定时器。内部关闭和预算等待重叠时，应分别记录取消发出、等待返回和最后一份许可结算的时间。本次没有测出最坏关闭时延，未改动计费和流量许可语义。
- [UDP 批量交付](../../Src/Prism/Network/Packet/Listener.cpp)失败或只接收前缀时，后续单包可能重新分类。[分发逻辑](../../Src/Prism/Network/Packet/Dispatch.cpp)还依赖当前关联状态。没有跨批次缓存分类结果，以保留原有交付顺序及路由语义。
- 本机同时观察过高负载成功和 `10055` 失败。若在目标环境重现，应同步记录错误发生的阶段、进程句柄数、UDP 端点计数、系统网络内存与线程调度状态。处理压力时先控制在途数量，避免在未知资源状态下增加无界重试。
- 功能集没有覆盖每个协议的外部客户端互操作。当前 CTest 未登记 `stress` 或 `interop` 标签用例。没有执行 Linux 验收、长时间浸泡、ASan、TSan 或公网探测。现有证据适用于本次构建、回环负载及所列配置。生产发布仍需在实际环境复核上述条件。
