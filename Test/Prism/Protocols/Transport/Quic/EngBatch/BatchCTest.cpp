/** @file BatchCTest.cpp @brief QUIC 批量发送在关闭时的借用生命周期。 */
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Types.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Quic::Detail
{
    /** @brief 检查连接发送队列与槽位在关闭和回滚时的状态。 */
    struct NativeConnDatagramTestAccess final
    {
        static auto Seed(QuicSession& Owner)
            -> void
        {
            for (std::uint8_t Value = 1; Value <= 3; ++Value)
            {
                Owner.Outbound_.emplace_back();
                auto& Packet = Owner.Outbound_.back();
                Packet.Data[0] = static_cast<std::byte>(Value);
                Packet.Length = 1U;
                Packet.Peer = Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 443);
                ++Owner.OutboundDataPackets_;
            }
        }

        [[nodiscard]] static auto Run(QuicSession& Owner)
            -> Net::awaitable<void>
        {
            Owner.Sending_ = true;
            try
            {
                co_await Owner.RunSendLoop();
            }
            catch (...)
            {
                Owner.Sending_ = false;
                throw;
            }
            Owner.Sending_ = false;
        }

        static auto Start(QuicSession& Owner)
            -> void
        {
            Owner.StartSendLoop();
        }

        static auto Close(QuicSession& Owner)
            -> void
        {
            Owner.CloseOnExecutor();
        }

        [[nodiscard]] static auto Queued(const QuicSession& Owner)
            -> std::size_t
        {
            return Owner.Outbound_.size();
        }

        [[nodiscard]] static auto Slots(const QuicSession& Owner)
            -> std::size_t
        {
            return Owner.OutboundDataPackets_;
        }

        static auto CheckOpenReservationsOnClose(QuicSession& Owner)
            -> void
        {
            Seed(Owner);
            {
                QuicSession::OutboundReservation First(Owner, false);
                First.Packet().Data[0] = std::byte{0x41};
                {
                    QuicSession::OutboundReservation Second(Owner, false);
                    Second.Packet().Data[0] = std::byte{0x42};
                    Owner.CloseOnExecutor();
                    EXPECT_EQ(Owner.Outbound_.size(), 5U);
                    EXPECT_EQ(Owner.OutboundDataPackets_, 5U);
                    EXPECT_EQ(First.Packet().Data[0], std::byte{0x41});
                    EXPECT_EQ(Second.Packet().Data[0], std::byte{0x42});
                }
                EXPECT_EQ(Owner.Outbound_.size(), 5U);
                EXPECT_EQ(Owner.OutboundDataPackets_, 5U);
                EXPECT_EQ(First.Packet().Data[0], std::byte{0x41});
            }
            EXPECT_TRUE(Owner.Outbound_.empty());
            EXPECT_EQ(Owner.OutboundDataPackets_, 0U);
            EXPECT_EQ(Owner.OpenOutboundReservations_, 0U);
        }

        static auto CheckBatchWake(QuicSession& Owner)
            -> void
        {
            Owner.OutboundDataPackets_ = QuicLimits::MaxOutboundDataPackets - 3U;
            Owner.PendingOutboundSpaceWaiters_ = 5U;
            Owner.WakeOutboundWriter();
            std::size_t Woken = 0;
            while (Owner.OutboundSpaceNotify_.try_receive([&Woken](boost::system::error_code) { ++Woken; }))
            {
            }
            EXPECT_EQ(Woken, 3U);
            Owner.PendingOutboundSpaceWaiters_ = 0U;
            Owner.OutboundDataPackets_ = 0U;
        }

        static auto RollbackWhileSending(QuicSession& Owner)
            -> void
        {
            {
                QuicSession::OutboundReservation Pending(Owner, false);
                Pending.Packet().Data[0] = std::byte{0x41};
            }
            EXPECT_EQ(Owner.Outbound_.size(), 4U);
            EXPECT_EQ(Owner.OutboundDataPackets_, 4U);
            EXPECT_EQ(Owner.RolledBackOutboundPackets_, 1U);
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Access = Prism::Quic::Detail::NativeConnDatagramTestAccess;

    /** @brief 暂停批量发送以检查其借用的包是否保持有效。 */
    class HeldSender final : public Prism::Contract::QuicDatagramSender
    {
    public:
        explicit HeldSender(const Net::any_io_executor Executor) : Started(Executor, 1), Release(Executor, 1)
        {
        }

        auto SendTo(std::span<const std::byte>, const Net::ip::udp::endpoint&)
            -> Net::awaitable<boost::system::error_code> override
        {
            co_return boost::system::error_code{};
        }

        auto SendBatch(std::span<const std::span<const std::byte>> Payloads, const Net::ip::udp::endpoint&)
            -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            ++Calls;
            Count = Payloads.size();
            (void)Started.try_send(boost::system::error_code{});
            boost::system::error_code Error;
            co_await Release.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (CheckPayloads && !Error)
            {
                PayloadsIntact = Payloads.size() == 3U;
                for (std::size_t Index = 0; Index < Payloads.size(); ++Index)
                {
                    PayloadsIntact = PayloadsIntact && Payloads[Index].size() == 1U &&
                        Payloads[Index][0] == static_cast<std::byte>(Index + 1U);
                }
            }
            if (!Error)
                Error = CompletionError;
            co_return std::vector<boost::system::error_code>(Count, Error);
        }

        Signal Started;
        Signal Release;
        std::size_t Calls{0};
        std::size_t Count{0};
        bool CheckPayloads{false};
        bool PayloadsIntact{false};
        boost::system::error_code CompletionError;
    };

    /** @brief 接收发送循环的完成通知与异常。 */
    struct Completion final
    {
        explicit Completion(const Net::any_io_executor Executor) : Done(Executor, 1)
        {
        }

        Signal Done;
        std::exception_ptr Failure;
    };

    auto RunBatchClose(Net::io_context& Io, const std::shared_ptr<HeldSender> Sender)
        -> Net::awaitable<void>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Sender = Sender;
        const auto Owner = std::make_shared<Prism::Quic::Detail::QuicSession>(Options);
        const auto Result = std::make_shared<Completion>(Io.get_executor());
        Access::Seed(*Owner);
        Net::co_spawn(Io, Access::Run(*Owner),
            [Result](std::exception_ptr Error)
            {
                Result->Failure = std::move(Error);
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        boost::system::error_code Error;
        co_await Sender->Started.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return;
        EXPECT_EQ(Sender->Count, 3U);
        Access::Close(*Owner);
        const auto Retained = Access::Queued(*Owner);
        EXPECT_EQ(Retained, 3U);
        Sender->CheckPayloads = Retained == 3U;
        EXPECT_TRUE(Sender->Release.try_send(boost::system::error_code{}));
        co_await Result->Done.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_FALSE(Result->Failure);
        EXPECT_TRUE(Sender->PayloadsIntact);
        EXPECT_EQ(Access::Queued(*Owner), 0U);
        EXPECT_EQ(Access::Slots(*Owner), 0U);
    }

    auto RunTrackedClose(Net::io_context& Io, const std::shared_ptr<HeldSender> Sender)
        -> Net::awaitable<void>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Sender = Sender;
        const auto Owner = std::make_shared<Prism::Quic::Detail::QuicSession>(Options);
        Access::Seed(*Owner);
        Access::Start(*Owner);
        boost::system::error_code Error;
        co_await Sender->Started.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return;
        EXPECT_EQ(Sender->Count, 3U);
        Access::Close(*Owner);
        const auto Retained = Access::Queued(*Owner);
        EXPECT_EQ(Retained, 3U);
        EXPECT_FALSE(Owner->IsRetired());
        Sender->CheckPayloads = Retained == 3U;
        EXPECT_TRUE(Sender->Release.try_send(boost::system::error_code{}));
        const auto Drained = co_await Owner->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Owner->IsRetired());
        EXPECT_TRUE(Sender->PayloadsIntact);
        EXPECT_EQ(Access::Queued(*Owner), 0U);
        EXPECT_EQ(Access::Slots(*Owner), 0U);
    }

    auto RunBatchRollback(Net::io_context& Io, const std::shared_ptr<HeldSender> Sender)
        -> Net::awaitable<void>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Sender = Sender;
        const auto Owner = std::make_shared<Prism::Quic::Detail::QuicSession>(Options);
        const auto Result = std::make_shared<Completion>(Io.get_executor());
        Access::Seed(*Owner);
        Net::co_spawn(Io, Access::Run(*Owner),
            [Result](std::exception_ptr Error)
            {
                Result->Failure = std::move(Error);
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        co_await Sender->Started.async_receive(Net::use_awaitable);
        Access::RollbackWhileSending(*Owner);
        Sender->CheckPayloads = true;
        EXPECT_TRUE(Sender->Release.try_send(boost::system::error_code{}));
        co_await Result->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Result->Failure);
        EXPECT_EQ(Sender->Calls, 1U);
        EXPECT_TRUE(Sender->PayloadsIntact);
        EXPECT_EQ(Access::Queued(*Owner), 0U);
        EXPECT_EQ(Access::Slots(*Owner), 0U);
        Access::Close(*Owner);
    }

    TEST(NativeBatchClose, BorrowedPacketsSurviveConnectionCloseUntilSendCompletes)
    {
        Net::io_context Io;
        const auto Sender = std::make_shared<HeldSender>(Io.get_executor());
        Net::steady_timer Watchdog(Io, std::chrono::seconds(5));
        bool TimedOut = false;
        std::exception_ptr Failure;
        Watchdog.async_wait(
            [&](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    TimedOut = true;
                    Sender->Started.cancel();
                    Sender->Release.cancel();
                }
            });
        Net::co_spawn(Io, RunBatchClose(Io, Sender),
            [&](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                (void)Watchdog.cancel();
            });
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Failure);
    }

    TEST(NativeBatchClose, CloseKeepsUncommittedNodesForTheirReservations)
    {
        Net::io_context Io;
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        const auto Owner = std::make_shared<Prism::Quic::Detail::QuicSession>(Options);
        Net::post(Io, [Owner] { Access::CheckOpenReservationsOnClose(*Owner); });
        Io.run();
    }

    TEST(NativeBatchClose, BatchWakeMatchesAvailableDataSlots)
    {
        Net::io_context Io;
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        const auto Owner = std::make_shared<Prism::Quic::Detail::QuicSession>(Options);
        Net::post(Io, [Owner] { Access::CheckBatchWake(*Owner); });
        Io.run();
    }

    TEST(NativeBatchClose, RollbackWaitsUntilBatchSenderReleasesBorrowedPackets)
    {
        Net::io_context Io;
        const auto Sender = std::make_shared<HeldSender>(Io.get_executor());
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunBatchRollback(Io, Sender),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(NativeBatchClose, TrackedCloseDrainsOnlyAfterBatchSenderRetires)
    {
        for (const bool ReturnCanceled : {false, true})
        {
            Net::io_context Io;
            const auto Sender = std::make_shared<HeldSender>(Io.get_executor());
            if (ReturnCanceled)
                Sender->CompletionError = Net::error::operation_aborted;
            Net::steady_timer Watchdog(Io, std::chrono::seconds(5));
            bool TimedOut = false;
            std::exception_ptr Failure;
            Watchdog.async_wait(
                [&](const boost::system::error_code Error)
                {
                    if (!Error)
                    {
                        TimedOut = true;
                        Sender->Started.cancel();
                        Sender->Release.cancel();
                    }
                });
            Net::co_spawn(Io, RunTrackedClose(Io, Sender),
                [&](std::exception_ptr Error)
                {
                    Failure = std::move(Error);
                    (void)Watchdog.cancel();
                });
            Io.run();
            EXPECT_FALSE(TimedOut);
            EXPECT_FALSE(Failure);
        }
    }
} // namespace
