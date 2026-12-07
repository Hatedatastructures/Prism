/**
 * @file DgWakeTest.cpp
 * @brief NativeDatagram 发送等待写入许可时的取消与关闭回归测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Providers.hpp>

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

#include "../EngBatch/DgSendAcc.hpp"
#include "../EngLoop/LoopHelp.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    /** @brief 选择唤醒挂起发送的操作。 */
    enum class WakeAction : std::uint8_t
    {
        /** @brief 取消数据报提供者的操作。 */
        Cancel,
        /** @brief 关闭数据报提供者。 */
        Close,
        /** @brief 发出父操作取消信号。 */
        ParentCancel,
    };

    /** @brief 持有发送缓冲、取消信号和完成结果。 */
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

    /**
     * @brief 发送数据报并通知测试结果。
     * @param Provider 共享持有的原生数据报提供者。
     * @param Observation 共享持有的缓冲和观察状态。
     * @return 等待发送结束并尝试发送完成信号。
     */
    auto SendAndComplete(std::shared_ptr<Quic::Detail::NativeDatagram> Provider,
        std::shared_ptr<SendObservation> Observation)
        -> Net::awaitable<void>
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

    /**
     * @brief 关闭客户端和服务端并检查排空结果。
     * @param Client 共享持有的客户端。
     * @param Server 共享持有的服务端。
     * @return 等待两端排空尝试结束。
     */
    auto CloseAndDrain(std::shared_ptr<Prism::Quic::Client> Client,
        std::shared_ptr<Prism::Quic::Server> Server)
        -> Net::awaitable<void>
    {
        Client->Close();
        Server->Close();
        const auto [ClientDrained, ServerDrained] = co_await (Client->Drain() && Server->Drain());
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Client->IsRetired());
        EXPECT_TRUE(Server->IsRetired());
    }

    /**
     * @brief 获取对应唤醒操作预期的发送错误。
     * @param Action 测试触发的操作。
     * @return 关闭对应 BrokenPipe，其余情况对应 Canceled。
     */
    [[nodiscard]] auto ExpectedError(const WakeAction Action)
        -> std::error_code
    {
        auto Error = Prism::Error::Canceled;
        if (Action == WakeAction::Close)
        {
            Error = Prism::Error::BrokenPipe;
        }
        return static_cast<std::error_code>(Prism::make_error_code(Error));
    }

    /**
     * @brief 在发送等待写许可时执行指定的取消或关闭操作。
     * @param Client 共享持有的客户端。
     * @param Server 共享持有的服务端。
     * @param Action 要执行的唤醒操作。
     * @return 等待发送观察和两端排空结束。
     */
    auto RunPendingSendWake(std::shared_ptr<Prism::Quic::Client> Client,
        std::shared_ptr<Prism::Quic::Server> Server, const WakeAction Action)
        -> Net::awaitable<void>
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
        auto Connection = Quic::Detail::DgSendAcc::Owner(*Provider);
        EXPECT_NE(Connection, nullptr);
        if (!Connection)
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }
        const auto PermitTaken = Quic::Detail::DgSendAcc::TakeWritePermit(*Connection);
        EXPECT_TRUE(PermitTaken);
        if (!PermitTaken)
        {
            co_await CloseAndDrain(std::move(Client), std::move(Server));
            co_return;
        }

        std::array<std::shared_ptr<SendObservation>, 2> Observations;
        std::size_t Count = Observations.size();
        if (Action == WakeAction::ParentCancel)
        {
            Count = 1U;
        }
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
                    EXPECT_TRUE(Quic::Detail::DgSendAcc::ReturnWritePermit(*Connection));
                }
            });
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            (void)co_await Observations[Index]->Completed.async_receive(Net::use_awaitable);
        }
        (void)Watchdog.cancel();
        if (!*TimedOut)
        {
            EXPECT_TRUE(Quic::Detail::DgSendAcc::ReturnWritePermit(*Connection));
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

    /**
     * @brief 驱动指定的发送唤醒测试场景。
     * @param Action 要执行的唤醒操作。
     */
    auto VerifyPendingSendWake(const WakeAction Action)
        -> void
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
