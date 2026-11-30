/** @file MixedTlsEndpointsTest.cpp @brief 验证 raw 与 Prism TLS 端点的四种组合。 */
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

#include "../Core/Resources.hpp"
#include "TlsPathCostRawAsioSupport.hpp"
#include "TlsPathCostSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsPathCost;
    namespace Harness = Prism::Test::TlsPathCostRawAsio;
    namespace Transport = Prism::Transport;
    using Tcp = Net::ip::tcp;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr std::size_t PayloadBytes = 64U * 1024U;

    struct CleanupProbe final
    {
        std::shared_ptr<void> Lease;
        std::weak_ptr<Transport::Reliable> Owner;
        bool LeaseAcquired{false};
        bool FailureInjected{false};
        bool ActiveBeforeDrain{false};
        bool RetiredBeforeRelease{true};
        bool OwnerAliveAtRelease{false};
        bool Released{false};
        bool DrainReturnedAfterRelease{false};
    };

    struct CleanupOutcome final
    {
        std::exception_ptr First;
        std::exception_ptr Recovery;
        bool AbortSucceeded{true};
    };

    [[nodiscard]] auto IsExpectedTls(const Cost::TlsMetadata& Metadata) noexcept -> bool
    {
        return Metadata.PeerVerified && Metadata.Version == Cost::ExpectedVersion &&
            Metadata.Cipher == Cost::ExpectedCipher;
    }

    [[nodiscard]] auto HasCompleteTransfer(const Harness::TransferCounters& Counters) noexcept -> bool
    {
        return Counters.Bytes == PayloadBytes && Counters.LogicalChunks == PayloadBytes / Cost::WriteBytes &&
            Counters.WriteAttempts >= Counters.LogicalChunks &&
            Counters.ReadAttempts >= Counters.LogicalChunks;
    }

    [[nodiscard]] auto ExceptionText(const std::exception_ptr& Error) -> std::string
    {
        if (!Error)
            return {};
        try
        {
            std::rethrow_exception(Error);
        }
        catch (const std::exception& Value)
        {
            return Value.what();
        }
        catch (...)
        {
            return "non-standard exception";
        }
    }

    class RawEndpoint final
    {
    public:
        RawEndpoint(Tcp::socket Socket, Net::ssl::context& Context)
            : Stream_(std::make_shared<Net::ssl::stream<Tcp::socket>>(std::move(Socket), Context))
        {
        }

        [[nodiscard]] auto Stream() const noexcept -> Net::ssl::stream<Tcp::socket>&
        {
            return *Stream_;
        }

        [[nodiscard]] auto Abort() noexcept -> bool
        {
            if (!Stream_)
                return true;
            boost::system::error_code Error;
            Stream_->next_layer().close(Error);
            return !Error;
        }

        [[nodiscard]] auto Finish() -> Net::awaitable<void>
        {
            if (!Stream_)
                co_return;
            boost::system::error_code Error;
            Stream_->next_layer().close(Error);
            if (Error)
                throw boost::system::system_error(Error);
            if (Stream_->next_layer().is_open())
                throw std::runtime_error("raw TLS socket remained open");
            Stream_.reset();
        }

    private:
        std::shared_ptr<Net::ssl::stream<Tcp::socket>> Stream_;
    };

    class PrismEndpoint final
    {
    public:
        PrismEndpoint(Tcp::socket Socket, Net::ssl::context& Context)
            : Carrier_(std::make_shared<Transport::Reliable>(std::move(Socket))),
              Stream_(std::make_shared<Transport::TlsStream>(Transport::Connector(Carrier_), Context))
        {
        }

        [[nodiscard]] auto Stream() const noexcept -> Transport::TlsStream&
        {
            return *Stream_;
        }

        auto PrepareFailureProbe(std::shared_ptr<CleanupProbe> Probe) -> void
        {
            Probe->Lease = Carrier_->AcquireDirectOperation();
            if (!Probe->Lease)
                throw std::runtime_error("could not acquire artificial direct lease");
            Probe->Owner = Carrier_;
            Probe->LeaseAcquired = Carrier_->HasActiveDirectOperation();
            Probe_ = std::move(Probe);
        }

        [[nodiscard]] auto Abort() noexcept -> bool
        {
            if (!Carrier_)
                return true;
            try
            {
                return Carrier_->Close().has_value();
            }
            catch (...)
            {
                return false;
            }
        }

        [[nodiscard]] auto Finish() -> Net::awaitable<void>
        {
            if (ShouldInjectFailure())
            {
                Probe_->FailureInjected = true;
                throw std::runtime_error("T82 injected cleanup failure");
            }
            if (Stream_)
            {
                const auto Activity = Stream_->Activity();
                auto* Io = dynamic_cast<Transport::Detail::IoActivity*>(Activity.get());
                if (!Io)
                    throw std::runtime_error("TLS activity is not IoActivity");
                co_await Net::post(Io->Executor(), Net::use_awaitable);
                if (!(co_await Io->WaitReturned()))
                    throw std::runtime_error("TLS callback did not return");
                const auto Drained = co_await Activity->Drain();
                if (!Drained)
                    throw std::runtime_error("TLS activity drain failed");
                if (!Activity->IsRetired())
                    throw std::runtime_error("TLS activity did not retire");
                Stream_.reset();
            }
            if (Carrier_)
            {
                ScheduleProbeRelease();
                const auto Closed = co_await Prism::Testing::CloseFixture(Carrier_);
                if (Probe_)
                    Probe_->DrainReturnedAfterRelease = Probe_->Released;
                if (!Closed.Succeeded())
                    throw std::runtime_error("TLS carrier close or drain failed");
                if (!Carrier_->Activity()->IsRetired())
                    throw std::runtime_error("TLS carrier did not close and drain");
                Carrier_.reset();
            }
        }

    private:
        /** @brief 判断测试注入是否仍待执行。 */
        [[nodiscard]] auto ShouldInjectFailure() const noexcept -> bool
        {
            return Probe_ && !Probe_->FailureInjected;
        }

        /** @brief 判断人工直接操作预约是否仍由测试持有。 */
        [[nodiscard]] auto HasProbeLease() const noexcept -> bool
        {
            return Probe_ && Probe_->Lease;
        }

        auto ScheduleProbeRelease() -> void
        {
            if (!HasProbeLease())
                return;
            Probe_->ActiveBeforeDrain = Carrier_->HasActiveDirectOperation();
            Probe_->RetiredBeforeRelease = Carrier_->Activity()->IsRetired();
            auto Lease = std::move(Probe_->Lease);
            Net::post(Carrier_->Executor(),
                [Probe = Probe_, Lease = std::move(Lease)]() mutable
                {
                    Probe->OwnerAliveAtRelease = !Probe->Owner.expired();
                    Lease.reset();
                    Probe->Released = true;
                });
        }

        std::shared_ptr<Transport::Reliable> Carrier_;
        std::shared_ptr<Transport::TlsStream> Stream_;
        std::shared_ptr<CleanupProbe> Probe_;
    };

    template <class SenderEndpoint, class ReceiverEndpoint>
    class MixedPair final
    {
    public:
        MixedPair(Cost::SocketPair Sockets, Cost::TlsContexts& Contexts)
            : Sender_(std::move(Sockets.Server), Contexts.Server),
              Receiver_(std::move(Sockets.Peer), Contexts.Client)
        {
            if (SSL_set1_host(Receiver_.Stream().native_handle(), "localhost") != 1)
                throw std::runtime_error("could not set TLS peer hostname");
        }

        [[nodiscard]] auto Abort() noexcept -> bool
        {
            const auto SenderClosed = Sender_.Abort();
            const auto ReceiverClosed = Receiver_.Abort();
            return SenderClosed && ReceiverClosed;
        }

        auto SetCleanupProbe(std::shared_ptr<CleanupProbe> Probe) noexcept -> void
        {
            Probe_ = std::move(Probe);
        }

        [[nodiscard]] auto Transfer() -> Net::awaitable<void>
        {
            co_await (Sender_.Stream().async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Receiver_.Stream().async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            const auto Metadata = Cost::InspectTls(Receiver_.Stream().native_handle());
            if (!IsExpectedTls(Metadata))
                throw std::runtime_error("TLS peer or negotiated parameters differ");
            Harness::TransferCounters Counters;
            const Harness::TransferPlan Plan{{PayloadBytes, true, false}, "mixed endpoint"};
            co_await Harness::TransferSome(Harness::TransferStreams{Sender_.Stream(), Receiver_.Stream()},
                Plan, Counters);
            if (!HasCompleteTransfer(Counters))
                throw std::runtime_error("mixed endpoint transfer counters are incomplete");
            co_await (Sender_.Stream().async_shutdown(Net::use_awaitable) &&
                Receiver_.Stream().async_shutdown(Net::use_awaitable));
            if (Probe_)
            {
                if constexpr (std::is_same_v<SenderEndpoint, PrismEndpoint>)
                    Sender_.PrepareFailureProbe(Probe_);
                else
                    throw std::runtime_error("cleanup probe requires Prism sender");
            }
        }

        [[nodiscard]] auto Finish(std::array<CleanupOutcome, 2>& Outcomes) -> Net::awaitable<void>
        {
            co_await FinishEndpoint(Sender_, Outcomes[0]);
            co_await FinishEndpoint(Receiver_, Outcomes[1]);
        }

    private:
        template <class Endpoint>
        static auto FinishEndpoint(Endpoint& Value, CleanupOutcome& Outcome) -> Net::awaitable<void>
        {
            try
            {
                co_await Value.Finish();
            }
            catch (...)
            {
                Outcome.First = std::current_exception();
            }
            if (!Outcome.First)
                co_return;
            Outcome.AbortSucceeded = Value.Abort();
            try
            {
                co_await Value.Finish();
            }
            catch (...)
            {
                Outcome.Recovery = std::current_exception();
            }
        }

        SenderEndpoint Sender_;
        ReceiverEndpoint Receiver_;
        std::shared_ptr<CleanupProbe> Probe_;
    };

    struct Outcome final
    {
        explicit Outcome(const Net::any_io_executor Executor) : Deadline(Executor)
        {
        }
        Net::steady_timer Deadline;
        std::exception_ptr Failure;
        std::array<CleanupOutcome, 2> Cleanup;
        bool Finished{false};
        bool TimedOut{false};
        bool AbortSucceeded{true};
    };

    template <class Pair>
    [[nodiscard]] auto RunPair(std::shared_ptr<Pair> Value, std::shared_ptr<Outcome> State)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await Value->Transfer();
        }
        catch (...)
        {
            Failure = std::current_exception();
            const auto Aborted = Value->Abort();
            State->AbortSucceeded = State->AbortSucceeded && Aborted;
        }
        co_await Value->Finish(State->Cleanup);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    template <class SenderEndpoint, class ReceiverEndpoint>
    auto RunCase(std::shared_ptr<CleanupProbe> Probe) -> void
    {
        Cost::TlsContexts Contexts;
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        auto Sockets = Cost::ConnectLoopback(Strand);
        const auto SenderOptions = Cost::ConfigureProductionTlsSocketOptions(Sockets.Server);
        const auto ReceiverOptions = Cost::ConfigureProductionTlsSocketOptions(Sockets.Peer);
        ASSERT_TRUE(SenderOptions.NoDelay);
        ASSERT_TRUE(ReceiverOptions.NoDelay);
        const auto Storage = Prism::Executor::ClosingStorage::ProcessStorage();
        const auto Before = Storage->Pending();
        auto Pair =
            std::make_shared<MixedPair<SenderEndpoint, ReceiverEndpoint>>(std::move(Sockets), Contexts);
        Pair->SetCleanupProbe(Probe);
        auto State = std::make_shared<Outcome>(Strand);
        State->Deadline.expires_after(std::chrono::seconds(15));
        State->Deadline.async_wait(
            [State, Pair](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                const auto Aborted = Pair->Abort();
                State->AbortSucceeded = State->AbortSucceeded && Aborted;
            });
        Net::co_spawn(Strand, RunPair(Pair, State),
            [State](std::exception_ptr Error)
            {
                State->Failure = std::move(Error);
                State->Finished = true;
                (void)State->Deadline.cancel();
            });
        Context.run();
        ASSERT_TRUE(State->Finished);
        ASSERT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->AbortSucceeded);
        EXPECT_EQ(Storage->Pending(), Before);
        for (const auto& Cleanup : State->Cleanup)
        {
            EXPECT_TRUE(Cleanup.AbortSucceeded);
            EXPECT_TRUE(ExceptionText(Cleanup.Recovery).empty()) << ExceptionText(Cleanup.Recovery);
        }
        if (Probe)
        {
            EXPECT_EQ(ExceptionText(State->Cleanup[0].First), "T82 injected cleanup failure");
            EXPECT_TRUE(Probe->LeaseAcquired);
            EXPECT_TRUE(Probe->ActiveBeforeDrain);
            EXPECT_FALSE(Probe->RetiredBeforeRelease);
            EXPECT_TRUE(Probe->OwnerAliveAtRelease);
            EXPECT_TRUE(Probe->Released);
            EXPECT_TRUE(Probe->DrainReturnedAfterRelease);
        }
        else
            EXPECT_TRUE(ExceptionText(State->Cleanup[0].First).empty())
                << "sender cleanup: " << ExceptionText(State->Cleanup[0].First);
        EXPECT_TRUE(ExceptionText(State->Cleanup[1].First).empty())
            << "receiver cleanup: " << ExceptionText(State->Cleanup[1].First);
        if (State->Failure)
            std::rethrow_exception(State->Failure);
    }

    TEST(MixedTlsEndpoints, RawSenderRawReceiver)
    {
        RunCase<RawEndpoint, RawEndpoint>({});
    }

    TEST(MixedTlsEndpoints, PrismSenderRawReceiver)
    {
        RunCase<PrismEndpoint, RawEndpoint>({});
    }

    TEST(MixedTlsEndpoints, RawSenderPrismReceiver)
    {
        RunCase<RawEndpoint, PrismEndpoint>({});
    }

    TEST(MixedTlsEndpoints, PrismSenderPrismReceiver)
    {
        RunCase<PrismEndpoint, PrismEndpoint>({});
    }

    TEST(MixedTlsEndpoints, CleanupFailureRetainsOwnerUntilArtificialLeaseRelease)
    {
        RunCase<PrismEndpoint, RawEndpoint>(std::make_shared<CleanupProbe>());
    }
} // namespace
