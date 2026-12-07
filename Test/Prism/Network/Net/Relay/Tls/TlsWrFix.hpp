/** @file TlsWrFix.hpp @brief 待写取消场景的 loopback socket 和 TLS context 夹具。 */
#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>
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

    /** @brief 记录 TLS 写入、读取调用及并发完成状态。 */
    struct TlsWriteObservation final
    {
        std::atomic_bool Entered{false};
        std::atomic_bool Completed{false};
        std::atomic_bool Active{false};
        std::atomic_size_t Calls{0};
        std::atomic_size_t Completions{0};
        std::atomic_size_t ConcurrentCalls{0};
        std::atomic_size_t Bytes{0};
        std::atomic_size_t ReadCalls{0};
    };

    /** @brief 包装字节流观察写入，并模拟读取返回 EOF。 */
    class WriteObservedByteStream final : public Prism::Transport::ByteStream
    {
    public:
        WriteObservedByteStream(std::unique_ptr<Prism::Transport::ByteStream> Inner,
            std::shared_ptr<TlsWriteObservation> Observation, std::shared_ptr<void> KeepAlive)
            : Inner_(std::move(Inner)), Observation_(std::move(Observation)), KeepAlive_(std::move(KeepAlive))
        {
        }

        auto ReadSome(std::span<std::byte>)
            -> Net::awaitable<Prism::IoResult> override
        {
            Observation_->ReadCalls.fetch_add(1U, std::memory_order_acq_rel);
            co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
        }

        auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            if (Observation_->Active.exchange(true, std::memory_order_acq_rel))
            {
                Observation_->ConcurrentCalls.fetch_add(1U, std::memory_order_acq_rel);
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            }
            Observation_->Calls.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Entered.store(true, std::memory_order_release);
            Observation_->Completed.store(false, std::memory_order_release);

            struct ActiveReset final
            {
                std::atomic_bool& Active;

                ~ActiveReset()
                {
                    Active.store(false, std::memory_order_release);
                }
            } Reset{Observation_->Active};

            const auto Result = co_await Inner_->WriteSome(Buffer);
            Observation_->Bytes.fetch_add(Result.Bytes, std::memory_order_acq_rel);
            Observation_->Completions.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Completed.store(true, std::memory_order_release);
            co_return Result;
        }

        auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_return co_await Inner_->ShutdownWrite();
        }

        auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

    private:
        std::unique_ptr<Prism::Transport::ByteStream> Inner_;
        std::shared_ptr<TlsWriteObservation> Observation_;
        std::shared_ptr<void> KeepAlive_;
    };

} // namespace Prism::Test::Relay::TlsWrFix
