/**
 * @file NativeSendLifecycleTestSupport.hpp
 * @brief native QUIC send-drain 测试共享的门控 sender、loopback peer 和观测器。
 */
#pragma once

#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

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

#include "LoopbackSupport.hpp"
#include "NativeDatagramSendTestAccess.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    enum class DrainAction : std::uint8_t
    {
        Cancel,
        Close,
    };

    constexpr auto ObservationTimeout = std::chrono::seconds(5);

    struct DrainSendObservation final
    {
        explicit DrainSendObservation(const Net::any_io_executor Executor) : Completed(Executor, 1)
        {
        }

        DatagramSignal Completed;
        std::unique_ptr<std::array<std::byte, 8>> Payload{std::make_unique<std::array<std::byte, 8>>()};
        std::size_t Bytes{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    struct StreamOperationObservation final
    {
        explicit StreamOperationObservation(const Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Quic::SharedStreamProvider Writer;
        std::array<std::byte, 8> Payload{};
        std::size_t Bytes{0U};
        std::error_code Error;
        bool ShutdownSucceeded{false};
        std::exception_ptr Failure;
    };

    auto SendAndComplete(std::shared_ptr<Quic::Detail::NativeDatagram> Provider,
        std::shared_ptr<DrainSendObservation> Observation) -> Net::awaitable<void>
    {
        Observation->Bytes = co_await Provider->Send(*Observation->Payload, Observation->Error);
    }

    auto RunFinShutdown(const std::shared_ptr<StreamOperationObservation> Observation) -> Net::awaitable<void>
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

    auto RunStreamWrite(const std::shared_ptr<StreamOperationObservation> Observation) -> Net::awaitable<void>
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

    auto SpawnStreamOperation(const Net::any_io_executor Executor,
        const std::shared_ptr<StreamOperationObservation> Observation, auto Operation) -> void
    {
        Net::co_spawn(Executor, Operation(Observation),
            [Observation](const std::exception_ptr Error)
            {
                if (Error)
                    Observation->Failure = Error;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    class GatedQuicDatagramSender final : public Prism::Contract::QuicDatagramSender,
                                          public std::enable_shared_from_this<GatedQuicDatagramSender>
    {
    public:
        GatedQuicDatagramSender(std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender,
            Net::any_io_executor Executor)
            : Sender_(std::move(Sender)), Started_(Executor, 1), Release_(Executor, 1),
              Completed_(std::move(Executor), 1)
        {
        }

        auto Arm(std::function<bool()> Eligible) -> void
        {
            Eligible_ = std::move(Eligible);
            Armed_ = true;
        }

        [[nodiscard]] auto Release() -> bool
        {
            return Release_.try_send(boost::system::error_code{});
        }

        auto Abort() noexcept -> void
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

        [[nodiscard]] auto WaitStarted() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Started_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        }

        [[nodiscard]] auto WaitCompleted() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Completed_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        }

        [[nodiscard]] auto SenderError() const noexcept -> boost::system::error_code
        {
            return SenderError_;
        }

        [[nodiscard]] auto IsHeld() const noexcept -> bool
        {
            return Held_;
        }

        [[nodiscard]] auto SendTo(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer) -> Net::awaitable<boost::system::error_code> override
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
        [[nodiscard]] auto TakeGate() -> bool
        {
            if (!Armed_ || !Eligible_ || !Eligible_())
            {
                return false;
            }
            Armed_ = false;
            return true;
        }

        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        DatagramSignal Started_;
        DatagramSignal Release_;
        DatagramSignal Completed_;
        std::function<bool()> Eligible_;
        boost::system::error_code SenderError_;
        bool Armed_{false};
        bool Held_{false};
    };

    struct GatedLoopbackPeers final
    {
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

        std::shared_ptr<Ssl::context> ServerTls;
        std::shared_ptr<Ssl::context> ClientTls;
        std::shared_ptr<Net::ip::udp::socket> ServerSocket;
        std::shared_ptr<Net::ip::udp::socket> ClientSocket;
        std::shared_ptr<GatedQuicDatagramSender> Sender;
        std::shared_ptr<Prism::Quic::Server> Server;
        std::shared_ptr<Prism::Quic::Client> Client;
    };

    auto StartAndHandshake(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<bool>
    {
        Peers->Client->Start();
        Peers->Server->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        co_return std::get<0>(Handshake) && std::get<1>(Handshake);
    }

    auto StartServerConnection(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<std::shared_ptr<Quic::Detail::NativeConnection>>
    {
        if (!co_await StartAndHandshake(Peers))
            co_return nullptr;
        const auto NativeDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        EXPECT_NE(NativeDatagram, nullptr);
        if (!NativeDatagram)
            co_return nullptr;
        auto Connection = Quic::Detail::NativeDatagramSendTestAccess::Owner(*NativeDatagram);
        EXPECT_NE(Connection, nullptr);
        co_return Connection;
    }

    auto OpenServerStream(const std::shared_ptr<GatedLoopbackPeers>& Peers)
        -> Net::awaitable<std::pair<Quic::SharedStreamProvider, Quic::SharedStreamProvider>>
    {
        auto Opened = co_await OpenAndAcceptBidirectionalStreams(Peers->Client, Peers->Server);
        EXPECT_TRUE(Opened);
        if (!Opened)
            co_return std::pair<Quic::SharedStreamProvider, Quic::SharedStreamProvider>{};
        co_return std::move(*Opened);
    }

    auto CloseAndDrain(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<void>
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
