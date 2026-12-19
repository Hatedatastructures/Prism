# Prism 文档

本目录包含面向使用者的操作指南和面向贡献者的开发资料。生产程序 target 为 `Prism`；公开接口位于 `Include/Prism/`，实现和私有头文件位于 `Src/Prism/`，功能测试位于 `Test/Prism/`。

## 使用 Prism

- [快速开始](Tutorial/Start.md)：从源码构建、启动 SOCKS5 示例并发起请求。
- [配置](Tutorial/Config.md)：完整示例、账户凭据、环境变量和当前配置限制。
- [协议支持](Tutorial/Protocols.md)：协议入口、binding、UDP/QUIC 和 Mihomo/Clash 互操作说明。
- [管理 API](Tutorial/Operations.md)：配置回环管理 endpoint、Fail-Closed 认证、防爆破策略与统计口径。
- [管理 API 详细参考](Tutorial/OperationsApi.md)：全部 36 个 HTTP/1.1 端点、传输限额、数据结构、状态码与调用示例。
- [部署](Tutorial/Deployment.md)：服务文件布局、凭据和 Linux systemd 示例。
- [故障排查](Tutorial/Debug.md)：监听、配置、认证、管理 API 和请求失败的排查步骤。
- [常见问题](Tutorial/Faq.md)：配置路径、演示凭据、UDP、Routes 和验收范围。

### 第一次使用时怎么读

如果你刚拿到 Prism，可以按这个顺序操作：

1. 先看[快速开始](Tutorial/Start.md)，确认程序能启动并完成一次 SOCKS5 请求。
2. 再看[配置说明](Tutorial/Config.md)，了解端口、账户和密码分别在哪里改。
3. 要连接其他协议或客户端时，查看[协议支持](Tutorial/Protocols.md)，确认服务端入口、binding 和客户端设置都匹配。
4. 部署到另一台机器前，阅读[部署](Tutorial/Deployment.md)和[故障排查](Tutorial/Debug.md)。

如果命令执行失败，先记录自己执行的完整命令、使用的配置文件路径和第一条错误，再按[故障排查](Tutorial/Debug.md)逐项检查。不要只根据配置文件里出现了某个协议名称，就判断它已经对外开放。

## 开发与验收

- [构建与测试](Testing.md)：CMake、CTest、可选互操作和性能验收边界。
- [架构与模块职责](Design.md)：当前实现的启动、请求和关闭路径。
- [源码导读与常见类](Prism/Guide.md) 沿实际调用链定位类的职责、创建者和实现。
- [Prism 开发入口](Prism/Readme.md)：代码入口与模块路径。

## 项目规范

- [C++ 编码规范](Standards/Coding.md) 涵盖命名、别名、声明组织、排版、Doxygen 注释和接口契约。
- [所有权与异步生命周期](Standards/Ownership.md) 说明资源借用、取消、半关闭、关闭和 drain 约定。
- [仓库执行与临时产物规范](Standards/Execute.md) 说明代码改动如何同步文档，以及工作前检查、产物管理和收尾要求。

## 互操作样例的边界

`Tutorial/Examples/` 下的 [`Matrix.json`](Tutorial/Examples/Matrix.json) 和 [`Client.yaml`](Tutorial/Examples/Client.yaml) 是互操作对照用测试 fixture，用于复现特定客户端组合，不等同于通用生产配置；其中的示例证书和私钥也已一并迁入该目录（[`cert.pem`](Tutorial/Examples/cert.pem)、[`key.pem`](Tutorial/Examples/key.pem)）。测试记录、客户端版本、运行条件和结果必须分别核对，不能从配置可解析推断互操作已通过。
