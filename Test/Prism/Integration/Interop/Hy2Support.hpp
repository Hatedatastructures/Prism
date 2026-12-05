/**
 * @file Hy2Support.hpp
 * @brief Hysteria2 外部互操作 server translation units 的私有共享契约。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <exception>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http3/NativeSrv.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <TestSupport/Prism/ProvAcct.hpp>

namespace Prism::Testing::Integration::Hysteria2::Interop
{
    namespace Net = boost::asio;

    /** @brief 保存 Hysteria2 互操作服务端选项。 */
    struct Options final
    {
        /** @brief 服务端监听地址文本。 */
        std::string Address{"127.0.0.1:19088"};
        /** @brief 测试认证使用的密码。 */
        std::string Password{"hysteria2_password"};
        /** @brief 是否运行数据报场景。 */
        bool Udp{false};
    };

    /** @brief 保存从地址文本拆分出的主机和端口。 */
    struct HostPort final
    {
        /** @brief 拥有的主机文本。 */
        std::string Host;
        /** @brief 解析出的端口号。 */
        std::uint16_t Port{0};
    };

    /** @brief 持有测试账户目录及其认证器。 */
    struct AuthFixture final
    {
        /** @brief 测试账户目录。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        /** @brief 目录提供的认证器。 */
        Prism::SharedAuthenticator Authenticator;
    };

    /** @brief 会话操作或排空的结果。 */
    using SessionRunResult = std::expected<void, Prism::Fault::Failure>;
    /** @brief QUIC 流操作的结果。 */
    using QuicStreamResult = std::expected<Prism::Quic::SharedStreamProvider,
                                            Prism::Fault::Failure>;

    /**
     * @brief 从参数对读取互操作服务端选项。
     * @param Argc 参数总数。
     * @param Argv 进程参数数组，仅在解析期间借用。
     * @return 包含解析结果的选项。
     * @details 未识别的参数对和末尾单个参数会被忽略。
     */
    [[nodiscard]] auto ParseOptions(int Argc, char** Argv)
        -> std::optional<Options>;

    /**
     * @brief 将地址文本拆分为主机与端口。
     * @param Value 待拆分的地址文本。
     * @return 包含主机副本和端口的结果；拆分或端口解析失败时返回空。
     */
    [[nodiscard]] auto SplitHostPort(std::string_view Value)
        -> std::optional<HostPort>;

    /**
     * @brief 将首次排空失败保存为异常。
     * @param[in,out] FirstError 已保存的异常；为空时可被首次失败替换。
     * @param Result 本次操作结果。
     */
    auto CaptureDrainFailure(std::exception_ptr& FirstError, SessionRunResult Result)
        -> void;

    /**
     * @brief 保存首次排空失败。
     * @param[in,out] FirstFailure 已保存的错误；仍成功时可被首次失败替换。
     * @param Result 本次操作结果。
     */
    auto CaptureDrainFailure(Prism::Fault::Failure& FirstFailure,
                             SessionRunResult Result)
        -> void;

    /**
     * @brief 输出会话操作失败及其原生错误。
     * @param Context 标识操作的文本。
     * @param Failure 待输出的错误。
     */
    auto ReportSessionRunFailure(const char* Context,
                                 const Prism::Fault::Failure& Failure)
        -> void;

    /**
     * @brief 创建带自签名证书和 HTTP/3 ALPN 的服务端 TLS 上下文。
     * @return 创建成功时返回上下文，证书配置失败时返回空指针。
     */
    [[nodiscard]] auto MakeServerTls()
        -> std::shared_ptr<Net::ssl::context>;

    /**
     * @brief 使用指定密码创建测试账户目录和认证器。
     * @param Password 测试认证密码。
     * @return 持有账户目录和认证器的夹具。
     */
    [[nodiscard]] auto MakeAuthenticator(std::string_view Password)
        -> AuthFixture;

    /**
     * @brief 依次等待 HTTP/3 会话和 QUIC 服务端排空。
     * @param Session 会话共享指针的引用，须保持有效直至协程完成。
     * @param Server 服务端共享指针的引用，须保持有效直至协程完成。
     * @return 两次排空结束后完成；失败时抛出首个错误。
     * @details 此函数不请求关闭。
     */
    auto DrainHttp3SessionAndQuicServer(
        const std::shared_ptr<Prism::Http3::NativeSrv>& Session,
        const std::shared_ptr<Prism::Quic::Server>& Server)
        -> Net::awaitable<void>;

    /**
     * @brief 请求关闭 QUIC 服务端并等待排空。
     * @param Server 服务端共享指针的引用，须保持有效直至协程完成。
     * @return 排空结束后完成；失败时抛出异常。
     */
    auto DrainQuicServer(const std::shared_ptr<Prism::Quic::Server>& Server)
        -> Net::awaitable<void>;

    /**
     * @brief 等待 QUIC 握手，未成功时关闭并排空服务端。
     * @param Server 服务端共享指针的引用，须保持有效直至协程完成。
     * @return 握手成功返回 true；未成功且排空结束返回 false，异常会传播。
     * @details 握手异常优先于排空异常。
     */
    auto WaitQuicHandshakeOrDrain(
        const std::shared_ptr<Prism::Quic::Server>& Server)
        -> Net::awaitable<bool>;

    /**
     * @brief 运行 Hysteria2 TCP 互操作服务端。
     * @param OptionsValue 按值接收的服务端选项。
     * @return 等待服务端结束后返回退出码。
     */
    auto RunTcpServer(Options OptionsValue)
        -> Net::awaitable<int>;

    /**
     * @brief 运行 Hysteria2 UDP 互操作服务端。
     * @param OptionsValue 按值接收的服务端选项。
     * @return 等待服务端结束后返回退出码。
     */
    auto RunUdpServer(Options OptionsValue)
        -> Net::awaitable<int>;
}
