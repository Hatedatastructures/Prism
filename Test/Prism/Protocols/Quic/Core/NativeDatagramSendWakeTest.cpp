/**
 * @file NativeDatagramSendWakeTest.cpp
 * @brief NativeDatagram 发送等待写入许可时的取消与关闭回归测试。
 */

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <system_error>
#include <tuple>
#include <utility>

#include "LoopbackSupport.hpp"
#include "NativeDatagramSendTestAccess.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    enum class WakeAction : std::uint8_t
    {
        Cancel,
        Close,
        ParentCancel,
    };

    struct SendObservation final
    {
        explicit SendObservation(const Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_signal ParentCancellation;
        std::array<std::byte, 8> Payload{};
        std::size_t Bytes{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    auto SendAndComplete(std::shared_ptr<Quic::Detail::NativeDatagram> Provider,
        std::shared_ptr<SendObservation> Observation) -> Net::awaitable<void>
    {
        (void)Observation->Started.try_send(boost::system::error_code{});
        try
        {
            Observation->Bytes = co_await Provider->Send(Observation->Payload, Observation->Error);
        }
        catch (...)
        {
            Observation->Failure = std::current_exception();
        }
        (void)Observation->Completed.try_send(boost::system::error_code{});
    }

    auto CloseAndDrain(std::shared_ptr<Prism::Quic::Client> Client,
        std::shared_ptr<Prism::Quic::Server> Server) -> Net::awaitable<void>
    {
        Client->Close();
        Server->Close();
        const auto [ClientDrained, ServerDrained] = co_await (Client->Drain() && Server->Drain());
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Client->IsRetired());
        EXPECT_TRUE(Server->IsRetired());
    }

    [[nodiscard]] auto ExpectedError(const WakeAction Action) -> std::error_code
    {
        const auto Error = Action == WakeAction::Close ? Prism::Error::BrokenPipe : Prism::Error::Canceled;
        return static_cast<std::error_code>(Prism::make_error_code(Error));
    }

    auto RunPendingSendWake(std::shared_ptr<Prism::Quic::Client> Client,
        std::shared_ptr<Prism::Quic::Server> Server, const WakeAction Action) -> Net::awaitable<void>
    {
        Client->Start();
        Server->Start();
        const auto Handshake = co_await (Client->WaitHandshake() && Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }

        auto BaseProvider = Client->Datagram();
        auto Provider = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(BaseProvider);
        EXPECT_NE(Provider, nullptr);
        if (!Provider)
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }
        auto Connection = Quic::Detail::NativeDatagramSendTestAccess::Owner(*Provider);
        EXPECT_NE(Connection, nullptr);
        if (!Connection)
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }
        const auto PermitTaken = Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*Connection);
        EXPECT_TRUE(PermitTaken);
        if (!PermitTaken)
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }

        std::array<std::shared_ptr<SendObservation>, 2> Observations;
        const std::size_t Count = Action == WakeAction::ParentCancel ? 1U : Observations.size();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto& Observation = Observations[Index];
            Observation = std::make_shared<SendObservation>(Provider->Executor());
            Net::co_spawn(Provider->Executor(), SendAndComplete(Provider, Observation),
                Net::bind_cancellation_slot(Observation->ParentCancellation.slot(), Net::detached));
            (void)co_await Observation->Started.async_receive(Net::use_awaitable);
        }
        co_await Net::post(Provider->Executor(), Net::use_awaitable);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            EXPECT_FALSE(Observations[Index]->Completed.ready());
        }

        if (Action == WakeAction::Cancel)
        {
            Provider->Cancel();
        }
        else if (Action == WakeAction::Close)
        {
            Provider->Close();
        }
        else
        {
            Observations[0]->ParentCancellation.emit(Net::cancellation_type::all);
        }
        auto TimedOut = std::make_shared<bool>(false);
        Net::steady_timer Watchdog(Provider->Executor(), std::chrono::seconds(1));
        Watchdog.async_wait(
            [Connection, TimedOut](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    *TimedOut = true;
                    EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*Connection));
                }
            });
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            (void)co_await Observations[Index]->Completed.async_receive(Net::use_awaitable);
        }
        (void)Watchdog.cancel();
        if (!*TimedOut)
        {
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*Connection));
        }
        EXPECT_FALSE(*TimedOut);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            EXPECT_FALSE(Observations[Index]->Failure);
            EXPECT_EQ(Observations[Index]->Bytes, 0U);
            EXPECT_EQ(Observations[Index]->Error, ExpectedError(Action));
        }

        if (!*TimedOut && !Observations[0]->Failure && Observations[0]->Error == ExpectedError(Action))
        {
            const DatagramProviderFollowup Followup{Client, Server, Provider, Server->Datagram(), *TimedOut};
            if (Action != WakeAction::Close)
            {
                co_await VerifyDatagramAfterCancel(Followup);
            }
            co_await VerifyBidiAfterDatagramClose(Followup);
        }
        co_await CloseAndDrain(std::move(Client), std::move(Server));
    }

    auto VerifyPendingSendWake(const WakeAction Action) -> void
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        const auto Client = Peers.Client;
        const auto Server = Peers.Server;
        const auto ClosePeers = [Client, Server]()
        {
            Client->Close();
            Server->Close();
        };
        RunLoopback(Ioc, RunPendingSendWake(Client, Server, Action),
            LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
    }

    TEST(NativeQuicLoopback, DatagramCancelCompletesSendBlockedOnWritePermit)
    {
        VerifyPendingSendWake(WakeAction::Cancel);
    }

    TEST(NativeQuicLoopback, DatagramCloseCompletesSendBlockedOnWritePermit)
    {
        VerifyPendingSendWake(WakeAction::Close);
    }

    TEST(NativeQuicLoopback, ParentCancelCompletesDatagramSendBlockedOnWritePermit)
    {
        VerifyPendingSendWake(WakeAction::ParentCancel);
    }
} // namespace
