/**
 * @file SendHelp.hpp
 * @brief native QUIC send-drain 测试共享的门控 sender、loopback peer 和观测器。
 */
#pragma once

#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Providers.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

#include "../EngBatch/DgSendAcc.hpp"
#include "../EngLoop/LoopHelp.hpp"

namespace
{
    /** @brief 本组测试使用的原生 QUIC 类型别名。 */
    namespace Quic = Prism::Quic;

    /** @brief 选择发送未完成时触发的操作。 */
    enum class DrainAction : std::uint8_t
    {
        /** @brief 请求取消。 */
        Cancel,
        /** @brief 请求关闭。 */
        Close,
    };

    /** @brief 等待异步观测完成的测试超时。 */
    constexpr auto ObservationTimeout = std::chrono::seconds(5);

    /** @brief 保存数据报发送结果及其缓冲。 */
    struct DrainSendObservation final
    {
        /**
         * @brief 创建数据报发送观测器。
         * @param Executor 完成信号使用的执行器。
         */
        explicit DrainSendObservation(const Net::any_io_executor Executor) : Completed(Executor, 1)
        {
        }

        /** @brief 发送协程退出时投递的完成信号。 */
        DatagramSignal Completed;
        /** @brief 发送期间保持有效的数据报缓冲。 */
        std::unique_ptr<std::array<std::byte, 8>> Payload{std::make_unique<std::array<std::byte, 8>>()};
        /** @brief 底层发送报告的字节数。 */
        std::size_t Bytes{0U};
        /** @brief 底层发送写入的错误。 */
        std::error_code Error;
        /** @brief 发送协程携带的未捕获异常。 */
        std::exception_ptr Failure;
    };

    /** @brief 保存流写入或半关闭操作的完成结果。 */
    struct StreamOperationObservation final
    {
        /**
         * @brief 创建流操作观测器。
         * @param Executor 起止信号使用的执行器。
         */
        explicit StreamOperationObservation(const Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        /** @brief 流操作开始后投递的信号。 */
        DatagramSignal Started;
        /** @brief 流操作协程退出时投递的信号。 */
        DatagramSignal Completed;
        /** @brief 操作期间持有的流提供者。 */
        Quic::SharedStreamProvider Writer;
        /** @brief 写入操作借用的固定测试缓冲。 */
        std::array<std::byte, 8> Payload{};
        /** @brief 流写入报告的字节数。 */
        std::size_t Bytes{0U};
        /** @brief 流写入写入的错误。 */
        std::error_code Error;
        /** @brief 半关闭返回成功值时为 true，返回失败值时为 false。 */
        bool ShutdownSucceeded{false};
        /** @brief 流操作协程携带的未捕获异常。 */
        std::exception_ptr Failure;
    };

    /**
     * @brief 发送观测缓冲并记录结果。
     * @param Provider 发送期间保持存活的共享数据报提供者。
     * @param Observation 发送期间保存缓冲和结果的共享观测器。
     * @return 等待底层发送结束；结果写入共享观测器。
     * @details 缓冲借用至底层发送协程结束。
     */
    auto SendAndComplete(std::shared_ptr<Quic::Detail::NativeDatagram> Provider,
        std::shared_ptr<DrainSendObservation> Observation)
        -> Net::awaitable<void>
    {
        Observation->Bytes = co_await Provider->Send(*Observation->Payload, Observation->Error);
    }

    /**
     * @brief 请求流的写入方向半关闭并记录是否成功。
     * @param Observation 保存流、信号和结果的共享观测器。
     * @return 等待半关闭结束；结果写入共享观测器。
     * @details 开始信号先于半关闭；异常保存到 Failure。
     */
    auto RunFinShutdown(const std::shared_ptr<StreamOperationObservation> Observation)
        -> Net::awaitable<void>
    {
        (void)Observation->Started.try_send(boost::system::error_code{});
        try
        {
            const auto Result = co_await Observation->Writer->ShutdownWrite();
            Observation->ShutdownSucceeded = Result.has_value();
        }
        catch (...)
        {
            Observation->Failure = std::current_exception();
        }
    }

    /**
     * @brief 写入观测缓冲并记录流写入结果。
     * @param Observation 保存流、缓冲和结果的共享观测器。
     * @return 等待流写入结束；结果写入共享观测器。
     * @details 缓冲借用至写入结束；异常写入 Failure。
     */
    auto RunStreamWrite(const std::shared_ptr<StreamOperationObservation> Observation)
        -> Net::awaitable<void>
    {
        (void)Observation->Started.try_send(boost::system::error_code{});
        try
        {
            Observation->Bytes =
                co_await Observation->Writer->Write(Observation->Payload, Observation->Error);
        }
        catch (...)
        {
            Observation->Failure = std::current_exception();
        }
    }

    /**
     * @brief 在执行器上启动流操作并投递完成信号。
     * @tparam Operation 接收共享观测器并产生 awaitable<void> 的可调用类型。
     * @param Executor 启动操作和完成信号使用的执行器。
     * @param Observation 操作和完成处理回调共同持有的观测器。
     * @param Operation 按值保存并在启动前调用一次的操作工厂。
     * @details 异常存 Failure，最后投递 Completed。
     */
    auto SpawnStreamOperation(const Net::any_io_executor Executor,
        const std::shared_ptr<StreamOperationObservation> Observation, auto Operation)
        -> void
    {
        Net::co_spawn(Executor, Operation(Observation),
            [Observation](const std::exception_ptr Error)
            {
                if (Error)
                    Observation->Failure = Error;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    /** @brief 在选中的数据报发送前设置可由测试释放的门控。 */
    class GatedQuicDatagramSender final : public Prism::Contract::QuicDatagramSender,
                                          public std::enable_shared_from_this<GatedQuicDatagramSender>
    {
    public:
        /**
         * @brief 创建可门控的数据报发送器。
         * @param Sender 门控释放后使用的共享底层发送器。
         * @param Executor 起止与释放信号使用的执行器。
         */
        GatedQuicDatagramSender(std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender,
            Net::any_io_executor Executor)
            : Sender_(std::move(Sender)), Started_(Executor, 1), Release_(Executor, 1),
              Completed_(std::move(Executor), 1)
        {
        }

        /**
         * @brief 设置下一次符合条件发送前的门控。
         * @param Eligible 判断当前发送是否应被门控的谓词。
         * @details 谓词在门控检查时调用，返回 false 时不消耗门控。
         */
        auto Arm(std::function<bool()> Eligible)
            -> void
        {
            Eligible_ = std::move(Eligible);
            Armed_ = true;
        }

        /**
         * @brief 尝试释放当前门控发送。
         * @return 释放信号被通道接受时为 true；通道已满或关闭时为 false。
         * @details true 只表示受理，不表示底层发送完成。
         */
        [[nodiscard]] auto Release()
            -> bool
        {
            return Release_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 关闭本门控器的全部信号通道。
         * @details 等待者由通道关闭结束；不关闭底层 Sender。
         */
        auto Abort() noexcept
            -> void
        {
            try
            {
                Started_.close();
                Release_.close();
                Completed_.close();
            }
            catch (...)
            {
            }
        }

        /**
         * @brief 等待发送进入门控。
         * @return 收到开始信号时返回成功码；通道关闭或取消时返回对应错误。
         * @details 本对象须保持存活至协程结束。
         */
        [[nodiscard]] auto WaitStarted()
            -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Started_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        }

        /**
         * @brief 等待一次已门控发送完成。
         * @return 收到完成信号时返回成功码；通道关闭或取消时返回对应错误。
         * @details 本对象须保持存活至协程结束。
         */
        [[nodiscard]] auto WaitCompleted()
            -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Completed_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        }

        /**
         * @brief 读取最近一次底层或门控发送错误。
         * @return 当前保存的错误码；尚未发生发送或最近发送成功时为空。
         */
        [[nodiscard]] auto SenderError() const noexcept
            -> boost::system::error_code
        {
            return SenderError_;
        }

        /**
         * @brief 查询是否有门控发送正等待释放。
         * @return 门控已捕获且尚未释放时返回 true，其他时刻返回 false。
         */
        [[nodiscard]] auto IsHeld() const noexcept
            -> bool
        {
            return Held_;
        }

        /**
         * @brief 按门控状态发送一个数据报。
         * @param Payload 借用的数据报缓冲，须保持有效至协程结束。
         * @param Peer 发送目标；进入首个等待点前会复制。
         * @return 门控放行后返回底层发送错误；门控失败时返回释放错误。
         * @details shared_from_this 保活至结束。
         */
        [[nodiscard]] auto SendTo(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            const auto Self = shared_from_this();
            const auto PeerCopy = Peer;
            const auto Gated = Self->TakeGate();
            if (Gated)
            {
                Self->Held_ = true;
                (void)Self->Started_.try_send(boost::system::error_code{});
                boost::system::error_code ReleaseError;
                co_await Self->Release_.async_receive(Net::redirect_error(Net::use_awaitable, ReleaseError));
                Self->Held_ = false;
                if (ReleaseError)
                {
                    Self->SenderError_ = ReleaseError;
                    (void)Self->Completed_.try_send(boost::system::error_code{});
                    co_return ReleaseError;
                }
            }
            if (!Self->Sender_)
            {
                const auto Error =
                    boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
                Self->SenderError_ = Error;
                if (Gated)
                {
                    (void)Self->Completed_.try_send(boost::system::error_code{});
                }
                co_return Error;
            }
            auto Error = co_await Self->Sender_->SendTo(Payload, PeerCopy);
            Self->SenderError_ = Error;
            if (Gated)
            {
                (void)Self->Completed_.try_send(boost::system::error_code{});
            }
            co_return Error;
        }

    private:
        /**
         * @brief 消费一次符合当前谓词的门控资格。
         * @return 门控已设置、谓词存在且返回 true 时返回 true 并解除设置；否则返回 false。
         */
        [[nodiscard]] auto TakeGate()
            -> bool
        {
            if (!Armed_ || !Eligible_ || !Eligible_())
            {
                return false;
            }
            Armed_ = false;
            return true;
        }

        /** @brief 释放门控后使用的底层发送器。 */
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        /** @brief 发送进入门控时投递的信号。 */
        DatagramSignal Started_;
        /** @brief 测试释放门控时投递的信号。 */
        DatagramSignal Release_;
        /** @brief 已门控发送退出时投递的信号。 */
        DatagramSignal Completed_;
        /** @brief 判断发送是否应被门控的谓词。 */
        std::function<bool()> Eligible_;
        /** @brief 最近一次门控或底层发送错误。 */
        boost::system::error_code SenderError_;
        /** @brief 是否仍允许下一次符合条件的发送占用门控。 */
        bool Armed_{false};
        /** @brief 门控发送当时是否正在等待释放。 */
        bool Held_{false};
    };

    /** @brief 持有门控发送器及其 QUIC 回环连接。 */
    struct GatedLoopbackPeers final
    {
        /**
         * @brief 创建绑定回环临时端口的 QUIC 对端。
         * @param Ioc 构造套接字和执行器时使用的上下文。
         */
        explicit GatedLoopbackPeers(Net::io_context& Ioc)
            : ServerTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_server)),
              ClientTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_client))
        {
            ConfigureH3Tls(*ServerTls, *ClientTls);
            ServerSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
            ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));

            Sender = std::make_shared<GatedQuicDatagramSender>(Prism::Testing::Quic::MakeSender(ServerSocket),
                Ioc.get_executor());
            Prism::Quic::ServerOptions ServerOptions;
            ServerOptions.Executor = Ioc.get_executor();
            ServerOptions.Socket = ServerSocket;
            ServerOptions.Sender = Sender;
            ServerOptions.TlsContext = ServerTls;
            ServerOptions.ExpectedAlpn = "h3";
            ServerOptions.MaxDatagrams = 64;
            Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

            Prism::Quic::ClientOptions ClientOptions;
            ClientOptions.Executor = Ioc.get_executor();
            ClientOptions.Socket = ClientSocket;
            ClientOptions.Peer = ServerSocket->local_endpoint();
            ClientOptions.TlsContext = ClientTls;
            ClientOptions.ServerName = "localhost";
            Client = std::make_shared<Prism::Quic::Client>(ClientOptions);
        }

        /** @brief 服务端 TLS 上下文。 */
        std::shared_ptr<Ssl::context> ServerTls;
        /** @brief 客户端 TLS 上下文。 */
        std::shared_ptr<Ssl::context> ClientTls;
        /** @brief 绑定回环临时端口的服务端 UDP 套接字。 */
        std::shared_ptr<Net::ip::udp::socket> ServerSocket;
        /** @brief 绑定回环临时端口的客户端 UDP 套接字。 */
        std::shared_ptr<Net::ip::udp::socket> ClientSocket;
        /** @brief 服务端使用的门控发送器。 */
        std::shared_ptr<GatedQuicDatagramSender> Sender;
        /** @brief 原生 QUIC 服务端。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 原生 QUIC 客户端。 */
        std::shared_ptr<Prism::Quic::Client> Client;
    };

    /**
     * @brief 启动回环两侧并等待双方握手。
     * @param Peers 借用的回环对端，须保持有效至协程结束。
     * @return 客户端与服务端握手均成功时为 true，任一侧失败时为 false。
     */
    auto StartAndHandshake(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<bool>
    {
        Peers->Client->Start();
        Peers->Server->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        co_return std::get<0>(Handshake) && std::get<1>(Handshake);
    }

    /**
     * @brief 握手后取得服务端原生连接所有者。
     * @param Peers 借用的回环对端，须保持有效至协程结束。
     * @return 握手及连接取得成功时返回共享所有者；任一步失败时返回空指针。
     */
    auto StartServerConnection(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<std::shared_ptr<Quic::Detail::QuicSession>>
    {
        if (!co_await StartAndHandshake(Peers))
            co_return nullptr;
        const auto NativeDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        EXPECT_NE(NativeDatagram, nullptr);
        if (!NativeDatagram)
            co_return nullptr;
        auto Connection = Quic::Detail::DgSendAcc::Owner(*NativeDatagram);
        EXPECT_NE(Connection, nullptr);
        co_return Connection;
    }

    /**
     * @brief 打开并接受一对双向 QUIC 流。
     * @param Peers 借用的回环对端，须保持有效至协程结束。
     * @return 成功时返回客户端与服务端流提供者，失败时返回空提供者对。
     */
    auto OpenServerStream(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<std::pair<Quic::SharedStreamProvider, Quic::SharedStreamProvider>>
    {
        auto Opened = co_await OpenAndAcceptBidirectionalStreams(Peers->Client, Peers->Server);
        EXPECT_TRUE(Opened);
        if (!Opened)
            co_return std::pair<Quic::SharedStreamProvider, Quic::SharedStreamProvider>{};
        co_return std::move(*Opened);
    }

    /**
     * @brief 关闭回环两侧并等待其排空和退休。
     * @param Peers 借用的回环对端，须保持有效至协程结束。
     * @return 等待两侧排空结束；成功和退休条件由断言检查。
     * @details 两侧关闭后共同 Drain，并断言已退休。
     */
    auto CloseAndDrain(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<void>
    {
        Peers->Client->Close();
        Peers->Server->Close();
        const auto Drain = co_await (Peers->Client->Drain() && Peers->Server->Drain());
        EXPECT_TRUE(std::get<0>(Drain));
        EXPECT_TRUE(std::get<1>(Drain));
        EXPECT_TRUE(Peers->Client->IsRetired());
        EXPECT_TRUE(Peers->Server->IsRetired());
    }

} // namespace
