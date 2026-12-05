/** @file TlsWrFix.hpp @brief 待写取消场景的 loopback socket 和 TLS context 夹具。 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <filesystem>
#include <memory>
#include <utility>

namespace Prism::Test::Relay::TlsWrFix
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    using Tcp = Net::ip::tcp;

    /** @brief 拥有一对已连接的 loopback TCP socket。 */
    struct SocketPair final
    {
        /** @brief 由监听端接受的 socket。 */
        Tcp::socket Server;
        /** @brief 主动连接监听端的 socket。 */
        Tcp::socket Peer;
    };

    /**
     * @brief 同步创建一对 loopback TCP 连接端点。
     * @param Executor 监听器和两个 socket 使用的执行器。
     * @return 拥有两端 socket 的结果；连接或接受失败时抛出异常。
     */
    [[nodiscard]] inline auto ConnectLoopbackPair(const Net::any_io_executor& Executor)
        -> SocketPair
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        boost::system::error_code Error;
        Peer.connect(Acceptor.local_endpoint(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        auto Server = Acceptor.accept(Error);
        if (Error)
            throw boost::system::system_error(Error);
        return SocketPair{std::move(Server), std::move(Peer)};
    }

    /**
     * @brief 创建加载仓库根目录证书和私钥的服务端 TLS 上下文。
     * @return 共享的服务端上下文；证书或私钥加载失败时抛出异常。
     */
    [[nodiscard]] inline auto MakeServerContext()
        -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_server);
        boost::system::error_code Error;
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        Context->use_certificate_chain_file((Repository / "cert.pem").generic_string(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Context->use_private_key_file((Repository / "key.pem").generic_string(), Ssl::context::pem, Error);
        if (Error)
            throw boost::system::system_error(Error);
        return Context;
    }

    /**
     * @brief 创建不验证对端证书的测试客户端 TLS 上下文。
     * @return 共享的客户端上下文。
     */
    [[nodiscard]] inline auto MakeClientContext()
        -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_client);
        Context->set_verify_mode(Ssl::verify_none);
        return Context;
    }

} // namespace Prism::Test::Relay::TlsWrFix
