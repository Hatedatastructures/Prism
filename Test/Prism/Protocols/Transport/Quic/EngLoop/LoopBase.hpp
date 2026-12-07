/**
 * @file LoopBase.hpp
 * @brief 原生 QUIC 回环测试的连接、TLS 和协程基础。
 */
#pragma once

#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    /** @brief 引入 awaitable 任务的并行等待运算符。 */
    using boost::asio::experimental::awaitable_operators::operator&&;

    /**
     * @brief 为测试 TLS 上下文生成并安装自签名证书和密钥。
     * @param Context 接收证书和私钥的 TLS 上下文。
     */
    auto LoadSelfSigned(Ssl::context& Context)
        -> void
    {
        auto* KeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* Key = nullptr;
        ASSERT_NE(KeyContext, nullptr);
        ASSERT_GT(EVP_PKEY_keygen_init(KeyContext), 0);
        ASSERT_GT(EVP_PKEY_CTX_set_rsa_keygen_bits(KeyContext, 2048), 0);
        ASSERT_GT(EVP_PKEY_keygen(KeyContext, &Key), 0);
        EVP_PKEY_CTX_free(KeyContext);
        ASSERT_NE(Key, nullptr);

        auto* Certificate = X509_new();
        ASSERT_NE(Certificate, nullptr);
        ASSERT_GT(X509_set_version(Certificate, 2), 0);
        ASSERT_GT(ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1), 0);
        ASSERT_NE(X509_gmtime_adj(X509_get_notBefore(Certificate), 0), nullptr);
        ASSERT_NE(X509_gmtime_adj(X509_get_notAfter(Certificate), 3600), nullptr);

        auto* Name = X509_NAME_new();
        ASSERT_NE(Name, nullptr);
        ASSERT_GT(X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
                      reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0),
            0);
        ASSERT_GT(X509_set_subject_name(Certificate, Name), 0);
        ASSERT_GT(X509_set_issuer_name(Certificate, Name), 0);
        X509_NAME_free(Name);
        ASSERT_GT(X509_set_pubkey(Certificate, Key), 0);
        ASSERT_GT(X509_sign(Certificate, Key, EVP_sha256()), 0);
        ASSERT_EQ(SSL_CTX_use_certificate(Context.native_handle(), Certificate), 1);
        ASSERT_EQ(SSL_CTX_use_PrivateKey(Context.native_handle(), Key), 1);
        X509_free(Certificate);
        EVP_PKEY_free(Key);
    }

    /** @brief 保存测试超时、失败时的清理回调和超时时长。 */
    struct LoopbackLifecycle final
    {
        /** @brief 超时时请求清理测试资源。 */
        std::function<void()> OnTimeout;
        /** @brief 测试任务异常时请求清理资源。 */
        std::function<void()> OnFailure;
        /** @brief 测试任务完成前的最长等待时长。 */
        std::chrono::seconds Timeout{5};
    };

    /** @brief 保存测试任务和超时监视任务的完成状态。 */
    struct LoopbackState final
    {
        /** @brief 测试任务完成回调是否已经执行。 */
        bool TaskCompleted{false};
        /** @brief 超时监视任务完成回调是否已经执行。 */
        bool WatchdogCompleted{false};
        /** @brief 监视线程定时器是否在测试任务完成前到期。 */
        bool TimeoutExpired{false};
        /** @brief 测试、监视或清理产生的首个异常；为空表示尚无异常。 */
        std::exception_ptr Failure;

        /**
         * @brief 任务未完成时执行超时清理并记录异常。
         * @param Lifecycle 提供超时清理回调的配置。
         */
        auto OnTimeout(const LoopbackLifecycle& Lifecycle)
            -> void
        {
            if (TaskCompleted)
                return;
            TimeoutExpired = true;
            try
            {
                Lifecycle.OnTimeout();
            }
            catch (...)
            {
                if (!Failure)
                    Failure = std::current_exception();
            }
        }

        /**
         * @brief 记录任务结果，执行失败清理并取消超时等待。
         * @param Lifecycle 提供失败清理回调的配置。
         * @param Watchdog 待取消的超时定时器。
         * @param Error 任务异常；没有异常时为空。
         */
        auto FinishTask(const LoopbackLifecycle& Lifecycle, Net::steady_timer& Watchdog,
            std::exception_ptr Error)
            -> void
        {
            TaskCompleted = true;
            if (Error && !Failure)
                Failure = Error;
            if (Error)
            {
                try
                {
                    Lifecycle.OnFailure();
                }
                catch (...)
                {
                    if (!Failure)
                        Failure = std::current_exception();
                }
            }
            Watchdog.cancel();
        }
    };

    /**
     * @brief 驱动回环测试和超时监视协程，等待双方退出。
     * @param Ioc 驱动两个协程的事件循环。
     * @param Task 按值移交给事件循环的测试任务。
     * @param Lifecycle 超时和失败清理回调及等待时长。
     */
    auto RunLoopback(Net::io_context& Ioc, auto Task, LoopbackLifecycle Lifecycle)
        -> void
    {
        auto Watchdog = std::make_shared<Net::steady_timer>(Ioc);
        Watchdog->expires_after(Lifecycle.Timeout);
        auto State = std::make_shared<LoopbackState>();
        Net::co_spawn(
            Ioc,
            [Watchdog, Lifecycle, State]() -> Net::awaitable<void>
            {
                boost::system::error_code ErrorCode;
                co_await Watchdog->async_wait(Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (!ErrorCode)
                    State->OnTimeout(Lifecycle);
            },
            [State](std::exception_ptr Ep)
            {
                State->WatchdogCompleted = true;
                if (Ep && !State->Failure)
                    State->Failure = std::move(Ep);
            });
        Net::co_spawn(Ioc, std::move(Task), [Lifecycle, Watchdog, State](std::exception_ptr Ep)
            { State->FinishTask(Lifecycle, *Watchdog, std::move(Ep)); });
        Ioc.run();
        if (State->Failure)
        {
            std::rethrow_exception(State->Failure);
        }
        if (State->TimeoutExpired)
        {
            throw std::runtime_error("native QUIC loopback watchdog expired");
        }
    }

    /**
     * @brief 配置测试服务端和客户端的 TLS 1.3 与 h3 ALPN。
     * @param ServerTls 接收自签名证书的服务端上下文。
     * @param ClientTls 不验证证书并声明 h3 的客户端上下文。
     */
    auto ConfigureH3Tls(Ssl::context& ServerTls, Ssl::context& ClientTls)
        -> void
    {
        LoadSelfSigned(ServerTls);
        SSL_CTX_set_alpn_select_cb(
            ServerTls.native_handle(),
            [](SSL*, const unsigned char** Out, unsigned char* OutLength, const unsigned char* In,
                unsigned int InLength, void*) -> int
            {
                static constexpr unsigned char H3[] = {0x02, 'h', '3'};
                if (SSL_select_next_proto(const_cast<unsigned char**>(Out), OutLength, H3, sizeof(H3), In,
                        InLength) == OPENSSL_NPN_NEGOTIATED)
                {
                    return SSL_TLSEXT_ERR_OK;
                }
                return SSL_TLSEXT_ERR_ALERT_FATAL;
            },
            nullptr);
        static constexpr unsigned char H3Alpn[] = {0x02, 'h', '3'};
        ClientTls.set_verify_mode(Ssl::verify_none);
        ASSERT_EQ(SSL_CTX_set_alpn_protos(ClientTls.native_handle(), H3Alpn, sizeof(H3Alpn)), 0);
    }

    /** @brief 配置回环服务端的数据报队列和接收方式。 */
    struct NativeLoopbackOptions final
    {
        /** @brief 服务端数据报队列的最大容量。 */
        std::size_t MaxDatagrams{64};
        /** @brief 可选的服务端生命周期事件回调。 */
        Prism::Quic::ServerLifecycleHandler OnLifecycle;
        /** @brief 是否由测试代码提供服务端数据报接收。 */
        bool ExternalReceive{false};
    };

    /** @brief 保存回环测试的 QUIC 两端及其 UDP 和 TLS 资源。 */
    struct NativeLoopbackPeers final
    {
        /**
         * @brief 创建使用本机 UDP 的 QUIC 测试端点。
         * @param Ioc 驱动两端的事件循环。
         * @param Options 服务端队列、事件回调和接收方式。
         */
        explicit NativeLoopbackPeers(Net::io_context& Ioc, NativeLoopbackOptions Options = {})
            : ServerTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_server)),
              ClientTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_client))
        {
            ConfigureH3Tls(*ServerTls, *ClientTls);
            ServerSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
            ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));

            Prism::Quic::ServerOptions ServerOptions;
            ServerOptions.Executor = Ioc.get_executor();
            ServerOptions.Socket = ServerSocket;
            ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
            ServerOptions.TlsContext = ServerTls;
            ServerOptions.ExpectedAlpn = "h3";
            ServerOptions.MaxDatagrams = Options.MaxDatagrams;
            ServerOptions.OnLifecycle = std::move(Options.OnLifecycle);
            if (Options.ExternalReceive)
            {
                ServerOptions.ExternalReceive = true;
                ServerOptions.LocalEndpoint = ServerSocket->local_endpoint();
            }
            Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

            Prism::Quic::ClientOptions ClientOptions;
            ClientOptions.Executor = Ioc.get_executor();
            ClientOptions.Socket = ClientSocket;
            ClientOptions.Peer = ServerSocket->local_endpoint();
            ClientOptions.TlsContext = ClientTls;
            ClientOptions.ServerName = "localhost";
            Client = std::make_shared<Prism::Quic::Client>(ClientOptions);
        }

        /** @brief 服务端共享持有的 TLS 上下文。 */
        std::shared_ptr<Ssl::context> ServerTls;
        /** @brief 客户端共享持有的 TLS 上下文。 */
        std::shared_ptr<Ssl::context> ClientTls;
        /** @brief 回环服务端 UDP socket。 */
        std::shared_ptr<Net::ip::udp::socket> ServerSocket;
        /** @brief 回环客户端 UDP socket。 */
        std::shared_ptr<Net::ip::udp::socket> ClientSocket;
        /** @brief 回环服务端连接 owner。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 回环客户端连接 owner。 */
        std::shared_ptr<Prism::Quic::Client> Client;
    };

    /** @brief 保存回环场景的客户端和服务端。 */
    struct StreamDatagramRequest final
    {
        /** @brief 回环服务端。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 回环客户端。 */
        std::shared_ptr<Prism::Quic::Client> Client;
    };

    /** @brief 保存回环流的客户端和服务端提供者。 */
    struct StreamRoundtripProviders final
    {
        Prism::Quic::SharedStreamProvider Client;
        Prism::Quic::SharedStreamProvider Server;
    };

    /**
     * @brief 等待 QUIC 握手并检查两侧启动状态。
     * @param Request 按值持有的回环客户端和服务端。
     * @return 等待结束时两侧握手均成功返回 true，否则返回 false。
     */
    inline auto RunHandshake(StreamDatagramRequest Request)
        -> Net::awaitable<bool>
    {
        using Net::experimental::awaitable_operators::operator&&;
        const auto Handshake = co_await (Request.Client->WaitHandshake() && Request.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        EXPECT_FALSE(Request.Client->Health().BoundedFailure);
        EXPECT_FALSE(Request.Server->Health().BoundedFailure);
        EXPECT_TRUE(Request.Client->Health().SocketReady);
        EXPECT_TRUE(Request.Client->Health().ReceiveLoopReady);
        EXPECT_TRUE(Request.Client->Health().HandshakeReady);
        EXPECT_TRUE(Request.Server->Health().SocketReady);
        EXPECT_TRUE(Request.Server->Health().ReceiveLoopReady);
        EXPECT_TRUE(Request.Server->Health().HandshakeReady);
        co_return std::get<0>(Handshake) && std::get<1>(Handshake);
    }

    using ServerClosedSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 可切换为静默丢弃数据报的测试发送器。 */
    class SilentQuicSender final : public Prism::Contract::QuicDatagramSender
    {
    public:
        explicit SilentQuicSender(std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender)
            : Sender_(std::move(Sender))
        {
        }

        auto Silence() noexcept
            -> void
        {
            Silent_ = true;
        }

        auto SendTo(std::span<const std::byte> Data, const Net::ip::udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            if (Silent_)
            {
                co_return boost::system::error_code{};
            }
            co_return co_await Sender_->SendTo(Data, Peer);
        }

    private:
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        bool Silent_{false};
    };

} // namespace
