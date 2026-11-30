/** @file NativeBatchCloseTest.cpp @brief QUIC 批量发送在关闭时的借用生命周期。 */
#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Protocols/Quic/Native/Connection.hpp>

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
    struct NativeConnectionDatagramTestAccess final
    {
        static auto Seed(NativeConnection& Owner) -> void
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

        [[nodiscard]] static auto Run(NativeConnection& Owner) -> Net::awaitable<void>
        {
            return Owner.RunSendLoop();
        }

        static auto Start(NativeConnection& Owner) -> void { Owner.StartSendLoop(); }
        static auto Close(NativeConnection& Owner) -> void { Owner.CloseOnExecutor(); }
        [[nodiscard]] static auto Queued(const NativeConnection& Owner) -> std::size_t
        {
            return Owner.Outbound_.size();
        }
        [[nodiscard]] static auto Slots(const NativeConnection& Owner) -> std::size_t
        {
            return Owner.OutboundDataPackets_;
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Access = Prism::Quic::Detail::NativeConnectionDatagramTestAccess;

    class HeldSender final : public Prism::Contract::QuicDatagramSender
    {
    public:
        explicit HeldSender(const Net::any_io_executor Executor) : Started(Executor, 1), Release(Executor, 1) {}

        auto SendTo(std::span<const std::byte>, const Net::ip::udp::endpoint&)
            -> Net::awaitable<boost::system::error_code> override
        {
            co_return boost::system::error_code{};
        }

        auto SendBatch(std::span<const std::span<const std::byte>> Payloads,
            const Net::ip::udp::endpoint&) -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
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
        std::size_t Count{0};
        bool CheckPayloads{false};
        bool PayloadsIntact{false};
        boost::system::error_code CompletionError;
    };

    struct Completion final
    {
        explicit Completion(const Net::any_io_executor Executor) : Done(Executor, 1) {}
        Signal Done;
        std::exception_ptr Failure;
    };

    auto RunBatchClose(Net::io_context& Io, const std::shared_ptr<HeldSender> Sender) -> Net::awaitable<void>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Sender = Sender;
        const auto Owner = std::make_shared<Prism::Quic::Detail::NativeConnection>(Options);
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

    auto RunTrackedClose(Net::io_context& Io, const std::shared_ptr<HeldSender> Sender) -> Net::awaitable<void>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Sender = Sender;
        const auto Owner = std::make_shared<Prism::Quic::Detail::NativeConnection>(Options);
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

    TEST(NativeBatchClose, BorrowedPacketsSurviveConnectionCloseUntilSendCompletes)
    {
        Net::io_context Io;
        const auto Sender = std::make_shared<HeldSender>(Io.get_executor());
        Net::steady_timer Watchdog(Io, std::chrono::seconds(5));
        bool TimedOut = false;
        std::exception_ptr Failure;
        Watchdog.async_wait([&](const boost::system::error_code Error)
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
            Watchdog.async_wait([&](const boost::system::error_code Error)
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
