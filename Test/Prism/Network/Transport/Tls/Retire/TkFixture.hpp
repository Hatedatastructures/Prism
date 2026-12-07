/** @file TkFixture.hpp @brief TLS 接管测试的载体和回环夹具。 */
#pragma once

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

#include <filesystem>
#include <memory>
#include <span>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 交付载体读写结果的测试通道。 */
    using ResultChannel =
        Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, Prism::IoResult)>;

    /** @brief 包装 TLS 载体以构造不透明层测试场景。 */
    class OpaqueTlsCarrier final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装下层载体并沿用其执行器。
         * @param Inner 非空的下层载体，由装饰器共享持有。
         */
        explicit OpaqueTlsCarrier(Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 借用下层载体。
         * @return 下层指针，装饰器持有该载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用只读的下层载体。
         * @return 下层指针，装饰器持有该载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

    protected:
        /**
         * @brief 向下层转发部分读取。
         * @param[out] Buffer 读取缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数及错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向下层转发部分写入。
         * @param Buffer 写入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数及错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向下层转发写半关闭。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向下层转发关闭动作。
         * @return 下层的关闭结果；失败时包含错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 向下层转发取消动作。
         * @return 下层的取消结果；失败时包含错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 被包装并共享持有的下层载体。 */
        Prism::SharedIoTransport Inner_;
    };

    /** @brief 持有接管测试的 TLS 上下文、载体和端点。 */
    struct TakeoverFixture final
    {
        /**
         * @brief 创建回环 TCP 端点及服务端和客户端 TLS 流。
         * @param Executor 驱动测试端点的执行器。
         * @param Opaque 为 true 时在服务端加入不透明载体，否则直接使用 TCP 载体。
         */
        explicit TakeoverFixture(Net::any_io_executor Executor, bool Opaque)
            : Executor_(std::move(Executor)), ServerContext_(Net::ssl::context::tls_server),
              ClientContext_(Net::ssl::context::tls_client)
        {
            const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
            ServerContext_.use_certificate_chain_file((Root / "cert.pem").string());
            ServerContext_.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
            ClientContext_.set_verify_mode(Net::ssl::verify_none);
            Net::ip::tcp::acceptor Acceptor(Executor_, {Net::ip::address_v4::loopback(), 0});
            Net::ip::tcp::socket ClientSocket(Executor_);
            ClientSocket.connect(Acceptor.local_endpoint());
            ServerLeaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            ClientLeaf_ = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
            ServerInput_ = ServerLeaf_;
            if (Opaque)
            {
                ServerInput_ = std::make_shared<OpaqueTlsCarrier>(ServerLeaf_);
            }
            Server_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerInput_),
                ServerContext_);
            Client_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf_),
                ClientContext_);
        }

        /**
         * @brief 并发执行服务端和客户端 TLS 握手。
         * @return 等待结束表示两端握手完成；握手失败时抛出异常。
         */
        auto Handshake()
            -> Net::awaitable<void>
        {
            co_await (Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Client_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        }

        /**
         * @brief 关闭载体并检查两端 TLS 活动排空结果。
         * @return 等待结束表示关闭回执及活动排空结果已检查；异步失败时可能抛出异常。
         */
        auto Close()
            -> Net::awaitable<void>
        {
            if (ServerInput_ != ServerLeaf_)
            {
                const auto WrapperClose = co_await Prism::Testing::CloseFixture(ServerInput_);
                Prism::Testing::ExpectFixtureCloseReceipt(WrapperClose);
            }
            const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf_);
            const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf_);
            Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
            Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
            EXPECT_TRUE((co_await Server_->Activity()->Drain()).has_value());
            EXPECT_TRUE((co_await Client_->Activity()->Drain()).has_value());
        }

        /** @brief 驱动回环端点的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 持有服务端证书和私钥的 TLS 上下文。 */
        Net::ssl::context ServerContext_;

        /** @brief 不校验证书的客户端 TLS 上下文。 */
        Net::ssl::context ClientContext_;

        /** @brief 服务端底部的 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ServerLeaf_;

        /** @brief 客户端底部的 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ClientLeaf_;

        /** @brief 服务端 TLS 流使用的直接或不透明载体。 */
        Prism::SharedIoTransport ServerInput_;

        /** @brief 服务端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Server_;

        /** @brief 客户端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Client_;
    };

} // namespace
