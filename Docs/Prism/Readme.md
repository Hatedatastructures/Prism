# Prism 开发入口

`Include/Prism/` 保存当前生产公共头文件，`Src/Prism/` 保存 `.cpp` 与私有头文件；CMake 可执行 target 为 `Prism`，功能测试位于 `Test/Prism/`。

如果你刚开始看代码，先确认自己要改的是用户配置、协议行为、网络入口还是生命周期，再按下面的路径定位。公共接口通常在 `Include/Prism/`，具体执行逻辑通常在对应的 `Src/Prism/` 模块；测试应优先找同模块和同场景的用例。

## 入口

- [调用链、资源回收与部署核查](Review.md)记录基线、变更证据及回环测量边界。
- 进程入口：`Src/Prism/Application/PrismMain.cpp`
- 公开启动声明：`Include/Prism/Application/App.hpp` 中的 `App::Start()`
- 启动实现：`Src/Prism/Application/Startup/Start.cpp`
- 启动回滚事务私有实现：`Src/Prism/Application/Startup/StartTransaction.hpp`
- 配置类型与解析：`Include/Prism/Application/Configuration/` 与 `Src/Prism/Application/Configuration/`
- 应用装配：`Include/Prism/Application/Assembly/` 与 `Src/Prism/Application/Assembly/`
- TCP session 调度：`Include/Prism/Runtime/` 与 `Src/Prism/Runtime/`
- UDP/QUIC ingress：`Include/Prism/Network/Boundary/` 与 `Src/Prism/Network/Boundary/`
- 协议 wire、认证与会话：`Include/Prism/Protocols/` 与 `Src/Prism/Protocols/`

## 模块边界

`Protocols/`（按 `Common/`、`Http/{V1,V2,V3}/`、`Proxy/`、`Multiplex/`、`Quic/`、`Tls/` 及载体协议目录组织）拥有协议行为；`Application/Composition/` 拥有配置到类型化 binding 的冷路径装配；`Network/Boundary/` 拥有数据报和 QUIC 入口；`Runtime/` 拥有 worker、listener、session 调度；`Application/` 拥有进程服务、管理接口与启动停机。

TCP acceptor 当前仍位于 Runtime。目标职责和当前实现差异应如实记录，不能通过文档或 CMake target 名称掩盖。

## 按修改目标找代码

| 你要修改的内容 | 建议从哪里开始 | 接着检查 |
| --- | --- | --- |
| JSON 字段、配置加载或配置报错 | `Application/Configuration/` | `Include/Prism/Application/Configuration/Check/` 校验逻辑和配置相关 CMake target |
| 程序启动、失败回滚或正常停机 | `Application/Startup/`、`Application/Shutdown/` | `App::Start()` 调用路径及对应 Application 模块实现 |
| SOCKS5、VLESS 等协议报文或认证 | `Protocols/Proxy/<协议名>/` | 同协议的 codec/session 源码及 `Test/Property/ProtocolCodecProp.cpp` |
| TCP listener、worker 或 session 调度 | `Runtime/` | `Test/Property/LifecycleProp.cpp` 及 Runtime 相关性能/属性用例 |
| UDP 或 QUIC 入口和准入 | `Network/Boundary/` | 对应 Boundary 与 QUIC 性能/协议测试 |
| DNS、上游拨号或通用转发 | `Network/Dns/`、`Network/Transport/` | `Test/Property/TransportProp.cpp` 及拨号/DNS 相关性能测试 |
| HTTP 管理 API | `Application/Admin/`、`Application/Commands/` | Admin 路由、会话认证与命令实现 |

第一次改一个模块时，同时查看该模块的 `CMakeLists.txt`：target 清单表达模块的编译边界。只找到头文件并不一定代表它已被目标编译或导出。

## 编码与注释检查

处理下列工作前，必须加载对应技能并执行与本次任务有关的全部检查。没有技能调用入口时，读取链接的 `SKILL.md` 并按正文执行。同一项工作同时符合两条时，两份都要执行。

| 工作 | 必须使用的技能 | 项目规范 |
| --- | --- | --- |
| 新增、修改或评审 C++ 代码，包括测试、重构和格式整理 | [prism-coding-style](../../.agents/skills/prism-coding-style/SKILL.md) | [命名与别名](../Standards/Coding.md#命名与别名)、[模块类型文件](../Standards/Coding.md#模块类型文件)、[声明组织](../Standards/Coding.md#声明组织)、[排版与签名](../Standards/Coding.md#排版与签名) |
| 新增、修改或评审 Doxygen 注释，或改动应记录的声明及接口行为 | [prism-doxygen-style](../../.agents/skills/prism-doxygen-style/SKILL.md) | [Doxygen 注释](../Standards/Coding.md#doxygen-注释)、[公共接口契约](../Standards/Coding.md#公共接口契约) |

交付前逐项核对受影响的写法。报告已运行的检查、实际发现的问题和仍需人工判断的条目。

## 专项检查

按本次改动或排查的问题选择相关技能。协议字段、状态机、配置映射和测试目标等细节在技能中给出了当前源码和验证入口。

| 工作 | 技能 | 同时核对 |
| --- | --- | --- |
| 协程、strand、取消或关闭 | [async-audit](../../.agents/skills/async-audit/SKILL.md) | [挂起点与借用](../Standards/Ownership.md#挂起点与借用)、[关闭次序](../Standards/Ownership.md#关闭次序) |
| PMR、分配器、连接池或缓冲池 | [memory-audit](../../.agents/skills/memory-audit/SKILL.md) | [资源与 PMR](../Standards/Ownership.md#资源与-pmr) |
| 入站协议接入、认证流程或协议会话 | [protocol-handler](../../.agents/skills/protocol-handler/SKILL.md) | [架构与模块职责](../Design.md)、[公共接口契约](../Standards/Coding.md#公共接口契约) |
| 协议识别、TLS 探测、预读或回落 | [recognition-audit](../../.agents/skills/recognition-audit/SKILL.md) | [挂起点与借用](../Standards/Ownership.md#挂起点与借用) |
| 帧、流控、转发或 UDP 出站 | [transport-audit](../../.agents/skills/transport-audit/SKILL.md) | [热路径规则](../Standards/Coding.md#热路径禁令)、[关闭次序](../Standards/Ownership.md#关闭次序) |
| 密码学、密钥材料或重放边界 | [crypto-audit](../../.agents/skills/crypto-audit/SKILL.md) | [敏感数据](../Standards/Coding.md#敏感数据) |
| 错误映射、错误响应或日志泄露 | [error-leak-audit](../../.agents/skills/error-leak-audit/SKILL.md) | [公共接口契约](../Standards/Coding.md#公共接口契约)、[敏感数据](../Standards/Coding.md#敏感数据) |
| 配置字段、默认值、校验或映射 | [map-config](../../.agents/skills/map-config/SKILL.md) | [配置说明](../Tutorial/Config.md)、[代码与文档同步](../Standards/Execute.md#代码与文档同步) |
| 崩溃、挂死或关闭时序排查 | [debug-cpp](../../.agents/skills/debug-cpp/SKILL.md) | [验证与证据](../Standards/Execute.md#验证与证据) |
| 会话日志、阶段序列或延迟分析 | [parse-proxylog](../../.agents/skills/parse-proxylog/SKILL.md) | [敏感数据](../Standards/Coding.md#敏感数据)、[验证与证据](../Standards/Execute.md#验证与证据) |
| GoogleTest、异步测试或真实装配验收 | [test-workflow](../../.agents/skills/test-workflow/SKILL.md) | [测试代码风格](../Standards/Coding.md#测试代码风格)、[构建与测试](../Testing.md) |

## 继续阅读

- [源码导读与常见类](Guide.md) 覆盖 TCP、UDP/QUIC、协议装配和关闭路径上的主要对象。
- [架构与责任边界](../Design.md)
- [构建与测试](../Testing.md)
- [代码风格与接口契约规范](../Standards/Coding.md)
- [所有权与异步生命周期](../Standards/Ownership.md)
- [配置](../Tutorial/Config.md)

面向使用者的协议入口、binding 和互操作范围见[协议支持说明](../Tutorial/Protocols.md)。协议 wire 与内部状态机的实现细节仍以 `Include/Prism/Protocols/`、`Src/Prism/Protocols/` 和对应的 `Test/Prism/Protocols/` 用例为准。
