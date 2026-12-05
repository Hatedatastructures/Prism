/**
 * @file DgCanTest.cpp
 * @brief NativeDatagram 等待 UDP 发送队列排空时的取消与关闭回归测试。
 */

#include "SendHelp.hpp"

namespace
{
    /**
     * @brief 获取取消或关闭后预期的发送错误。
     * @param Action 测试触发的操作。
     * @return 关闭对应 BrokenPipe，其余情况对应 Canceled。
     */
    [[nodiscard]] auto ExpectedDrainError(const DrainAction Action)
        -> std::error_code
    {
        auto Error = Prism::Error::Canceled;
        if (Action == DrainAction::Close)
        {
            Error = Prism::Error::BrokenPipe;
        }
        return static_cast<std::error_code>(Prism::make_error_code(Error));
    }

    /**
     * @brief 在 UDP 发送门控期间验证取消或关闭的影响。
     * @param Peers 借用的回环连接状态，须保持至协程结束。
     * @param Action 测试触发的取消或关闭操作。
     * @return 等待发送、门控释放及连接排空尝试结束。
     */
    auto RunGatedDatagramDrain(const std::shared_ptr<GatedLoopbackPeers>& Peers, const DrainAction Action)
        -> Net::awaitable<void>
    {
        if (!co_await StartAndHandshake(Peers))
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const auto BaseProvider = Peers->Server->Datagram();
        const auto Provider = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(BaseProvider);
        EXPECT_NE(Provider, nullptr);
        if (!Provider)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        const auto Connection = Quic::Detail::DgSendAcc::Owner(*Provider);
        EXPECT_NE(Connection, nullptr);
        if (!Connection)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const auto Drained =
            co_await Quic::Detail::DgSendAcc::WaitForSendDrain(*Connection);
        EXPECT_TRUE(Drained);
        if (!Drained)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const std::weak_ptr<Quic::Detail::NativeConn> WeakConnection = Connection;
        Peers->Sender->Arm(
            [WeakConnection]()
            {
                const auto Connection = WeakConnection.lock();
                return Connection &&
                    (Quic::Detail::DgSendAcc::HasActiveDatagramSend(*Connection) ||
                        Quic::Detail::DgSendAcc::IsSendDrainPending(*Connection));
            });

        auto Observation = std::make_shared<DrainSendObservation>(Provider->Executor());
        Observation->Payload->fill(std::byte{0x5a});
        const auto Expected = *Observation->Payload;
        Net::co_spawn(Provider->Executor(), SendAndComplete(Provider, Observation),
            [Observation](std::exception_ptr Error)
            {
                Observation->Failure = std::move(Error);
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });

        const auto GateError = co_await Peers->Sender->WaitStarted();
        EXPECT_FALSE(GateError);
        if (GateError)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }
        co_await Net::post(Provider->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Peers->Sender->IsHeld());
        EXPECT_TRUE(Quic::Detail::DgSendAcc::IsSendDrainPending(*Connection));
        (void)co_await Observation->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Observation->Failure);
        EXPECT_EQ(Observation->Bytes, Expected.size());
        EXPECT_FALSE(Observation->Error);

        if (Action == DrainAction::Cancel)
        {
            Provider->Cancel();
        }
        else
        {
            Provider->Close();
        }
        co_await Net::post(Provider->Executor(), Net::use_awaitable);
        EXPECT_EQ(Provider->IsClosed(), Action == DrainAction::Close);
        EXPECT_FALSE(Peers->Client->Health().Closed || Peers->Server->Health().Closed);
        Observation->Payload.reset();
        auto Reused = std::make_unique<std::array<std::byte, 8>>();
        Reused->fill(std::byte{0xa5});
        EXPECT_TRUE(Peers->Sender->IsHeld());
        EXPECT_TRUE(Quic::Detail::DgSendAcc::IsSendDrainPending(*Connection));
        std::error_code ReusedError;
        const auto ReusedBytes = co_await Provider->Send(*Reused, ReusedError);
        if (Action == DrainAction::Close)
        {
            EXPECT_EQ(ReusedBytes, 0U);
            EXPECT_EQ(ReusedError, ExpectedDrainError(Action));
        }
        else
        {
            EXPECT_EQ(ReusedBytes, Reused->size());
            EXPECT_FALSE(ReusedError);
        }

        const auto Released = Peers->Sender->Release();
        EXPECT_TRUE(Released);
        if (!Released)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }
        const auto CompletionError = co_await Peers->Sender->WaitCompleted();
        EXPECT_FALSE(CompletionError);
        EXPECT_FALSE(Peers->Sender->SenderError());
        const auto ClientDatagram = Peers->Client->Datagram();
        EXPECT_NE(ClientDatagram, nullptr);
        if (ClientDatagram)
        {
            std::array<std::byte, 8> Received{};
            std::error_code ReceiveError;
            EXPECT_EQ(co_await ClientDatagram->Receive(Received, ReceiveError), Expected.size());
            EXPECT_FALSE(ReceiveError);
            EXPECT_EQ(Received, Expected);
        }
        co_await CloseAndDrain(Peers);
    }

    /**
     * @brief 驱动指定的门控发送测试场景。
     * @param Action 测试触发的取消或关闭操作。
     */
    auto VerifyGatedDatagramDrain(const DrainAction Action)
        -> void
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunGatedDatagramDrain(Peers, Action),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(10)});
    }

    TEST(NativeQuicLoopback, DatagramCancelCompletesSendBlockedOnUdpSenderDrain)
    {
        VerifyGatedDatagramDrain(DrainAction::Cancel);
    }

    TEST(NativeQuicLoopback, DatagramCloseCompletesSendBlockedOnUdpSenderDrain)
    {
        VerifyGatedDatagramDrain(DrainAction::Close);
    }

} // namespace
