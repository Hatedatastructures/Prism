/** @file TlsPeerCloseProductionTest.cpp @brief 真实 TLS 中继的对端断开与退休。 */
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using ProgressSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    constexpr std::size_t BufferSize = 4096U;
    constexpr std::array Payload{std::byte{0x51}, std::byte{0x00}, std::byte{0xa7}, std::byte{0xff}};

    struct SocketPair final
    {
        Tcp::socket Server;
        Tcp::socket Peer;
    };

    [[nodiscard]] auto ConnectLoopback(const Net::any_io_executor& Executor) -> SocketPair
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    struct Scenario final
    {
        explicit Scenario(Net::any_io_executor Value)
            : Executor(std::move(Value)), Done(Executor, 1), Deadline(Executor),
              Bytes(std::make_shared<Prism::Memory::BytePool>(
                  Prism::Memory::BytePoolOptions{Prism::Transport::BufferPool::BlockSize, 16U})),
              RelayBuffers(std::make_shared<Prism::Transport::BufferPool>(Bytes, Executor))
        {
        }

        auto CancelAndClose() -> void
        {
            Cancellation.emit(Net::cancellation_type::terminal);
            if (Inbound)
            {
                (void)Inbound->Cancel();
                (void)Inbound->Close();
            }
            if (Outbound)
            {
                (void)Outbound->Cancel();
                (void)Outbound->Close();
            }
            boost::system::error_code Error;
            if (Client)
                Client->next_layer().close(Error);
            if (Upstream)
                Upstream->close(Error);
        }

        auto CancelDeadlineWhenFinished() -> void
        {
            if (ScenarioFinished && (!RelayStarted || RelayFinished))
                (void)Deadline.cancel();
        }

        Net::any_io_executor Executor;
        Signal Done;
        Net::steady_timer Deadline;
        Net::cancellation_signal Cancellation;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        std::shared_ptr<Ssl::context> ServerContext;
        std::shared_ptr<Ssl::context> ClientContext;
        std::shared_ptr<Prism::Transport::Reliable> Server;
        std::shared_ptr<Prism::Transport::Reliable> Outbound;
        std::shared_ptr<Ssl::stream<Tcp::socket>> Client;
        std::shared_ptr<Tcp::socket> Upstream;
        Prism::SharedTransmission Inbound;
        Prism::Network::Relay::Result Result;
        std::exception_ptr RelayError;
        std::exception_ptr ScenarioError;
        boost::system::error_code PeerCloseError;
        bool RelayStarted{false};
        bool RelayFinished{false};
        bool ScenarioFinished{false};
        bool TimedOut{false};
        bool NativeTlsReady{false};
        bool PayloadMatched{false};
        bool TransferredBeforeClose{false};
        bool DirectBeforeClose{false};
        bool DirectAfterRelay{true};
        bool InboundDrained{false};
        bool OutboundDrained{false};
        bool InboundRetired{false};
        bool OutboundRetired{false};
    };

    struct DeadlineHandler final
    {
        std::shared_ptr<Scenario> State;
        auto operator()(const boost::system::error_code Error) const -> void
        {
            if (Error)
                return;
            State->TimedOut = true;
            State->CancelAndClose();
        }
    };

    struct RelayCompletion final
    {
        std::shared_ptr<Scenario> State;
        auto operator()(std::exception_ptr Error, Prism::Network::Relay::Result Result) const -> void
        {
            State->RelayError = std::move(Error);
            State->Result = std::move(Result);
            State->RelayFinished = true;
            (void)State->Done.try_send(boost::system::error_code{});
            State->CancelDeadlineWhenFinished();
        }
    };

    struct ScenarioCompletion final
    {
        std::shared_ptr<Scenario> State;
        auto operator()(std::exception_ptr Error) const -> void
        {
            State->ScenarioError = std::move(Error);
            State->ScenarioFinished = true;
            if (State->ScenarioError)
                State->CancelAndClose();
            State->CancelDeadlineWhenFinished();
        }
    };

    [[nodiscard]] auto ClientHandshake(const std::shared_ptr<Scenario> State)
        -> Net::awaitable<boost::system::error_code>
    {
        boost::system::error_code Error;
        co_await State->Client->async_handshake(Ssl::stream_base::client,
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Error;
    }

    auto UpgradeTls(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        auto Upgrade = Prism::Transport::UpgradeNativeTls(
            {State->Server, State->ServerContext, std::chrono::seconds(10), State->Bytes});
        auto [Tls, ClientError] = co_await (std::move(Upgrade) && ClientHandshake(State));
        State->NativeTlsReady = Tls.Attempted && Tls.Failure.Succeeded() && Tls.Transport && !ClientError &&
            std::dynamic_pointer_cast<Prism::Transport::Encrypted>(Tls.Transport) != nullptr;
        if (!State->NativeTlsReady)
            throw std::runtime_error("native TLS handshake did not complete");
        State->Inbound = std::move(Tls.Transport);
    }

    auto StartRelay(const std::shared_ptr<Scenario>& State) -> void
    {
        Prism::Network::Relay::Request Request{.Inbound = State->Inbound,
            .Outbound = State->Outbound,
            .BufferSize = BufferSize,
            .IdleTimeout = std::chrono::milliseconds::zero(),
            .Bytes = State->Bytes,
            .RelayBuffers = State->RelayBuffers};
        State->RelayStarted = true;
        Net::co_spawn(State->Executor, Prism::Network::Relay::Run(std::move(Request)),
            Net::bind_cancellation_slot(State->Cancellation.slot(), RelayCompletion{State}));
    }

    auto ExchangeAndClose(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Net::async_write(*State->Upstream, Net::buffer(Payload),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            throw boost::system::system_error(Error);
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_read(*State->Client, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            throw boost::system::system_error(Error);
        State->PayloadMatched = Received == Payload;
        State->TransferredBeforeClose = !State->Outbound->IsOpen() && !State->RelayFinished;
        State->DirectBeforeClose = State->Server->HasActiveDirectOperation();
        if (!State->PayloadMatched || !State->TransferredBeforeClose || !State->DirectBeforeClose)
            throw std::runtime_error("production transfer or pending direct TLS operation was not observed");
        State->Client->next_layer().close(State->PeerCloseError);
        if (State->PeerCloseError)
            throw boost::system::system_error(State->PeerCloseError);
    }

    auto WaitForRetirement(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        if (!State->RelayFinished)
            co_await State->Done.async_receive(Net::use_awaitable);
        State->DirectAfterRelay = State->Server->HasActiveDirectOperation();
        State->InboundDrained = (co_await State->Inbound->Activity()->Drain()).has_value();
        State->OutboundDrained = (co_await State->Outbound->Activity()->Drain()).has_value();
        State->InboundRetired = State->Inbound->Activity()->IsRetired();
        State->OutboundRetired = State->Outbound->Activity()->IsRetired();
        boost::system::error_code Error;
        State->Upstream->close(Error);
    }

    auto RunScenario(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        co_await UpgradeTls(State);
        StartRelay(State);
        co_await ExchangeAndClose(State);
        co_await WaitForRetirement(State);
    }

    auto Configure(const std::shared_ptr<Scenario>& State) -> void
    {
        auto TlsSockets = ConnectLoopback(State->Executor);
        auto UpstreamSockets = ConnectLoopback(State->Executor);
        State->ServerContext = std::make_shared<Ssl::context>(Ssl::context::tls_server);
        State->ClientContext = std::make_shared<Ssl::context>(Ssl::context::tls_client);
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        State->ServerContext->use_certificate_chain_file((Repository / "cert.pem").generic_string());
        State->ServerContext->use_private_key_file((Repository / "key.pem").generic_string(),
            Ssl::context::pem);
        State->ClientContext->set_verify_mode(Ssl::verify_none);
        State->Server = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Server));
        State->Outbound = std::make_shared<Prism::Transport::Reliable>(std::move(UpstreamSockets.Server));
        State->Client =
            std::make_shared<Ssl::stream<Tcp::socket>>(std::move(TlsSockets.Peer), *State->ClientContext);
        State->Upstream = std::make_shared<Tcp::socket>(std::move(UpstreamSockets.Peer));
    }

    struct RetirementProbe final
    {
        std::shared_ptr<Scenario> State;
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
        Prism::Fault::Failure FirstFailure;
        Prism::Fault::Failure SecondFailure;
        Prism::Fault::Failure FinalFailure;
        bool FirstRetired{true};
        bool SecondRetired{true};
        bool FinalRetired{false};
        bool DirectHeld{false};
        bool DirectReleased{false};
        bool OwnerRetained{false};
        bool OwnerRetainedAfterPost{false};
        bool CloseAccepted{false};
        bool RootDrained{false};
        bool LeafDrained{false};
        bool RootRetired{false};
        bool LeafRetired{false};
    };

    auto PrepareRetirementProbe(std::shared_ptr<RetirementProbe> Probe)
        -> Net::awaitable<std::shared_ptr<Prism::Transport::RelaySessionRetirement>>
    {
        co_await UpgradeTls(Probe->State);
        co_await Net::post(Probe->State->Executor, Net::use_awaitable);
        auto Session =
            co_await Prism::Transport::RelaySession::Open(Probe->State->Inbound, Probe->State->Executor);
        if (!Session || !Session->HasTls())
            throw std::runtime_error("TLS relay session was not opened");
        if (!(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS data plane activation failed");
        auto Created = Prism::Transport::RelaySessionRetirement::Create(Session);
        if (!Created)
            throw std::runtime_error("retirement owner was not created");
        co_return std::move(*Created);
    }

    auto FinishRetirementProbe(std::shared_ptr<RetirementProbe> Probe) -> Net::awaitable<void>
    {
        const auto Closed = Probe->State->Inbound->Close();
        Probe->CloseAccepted = Closed.has_value();
        Probe->RootDrained = (co_await Probe->State->Inbound->Activity()->Drain()).has_value();
        Probe->LeafDrained = (co_await Probe->State->Server->Activity()->Drain()).has_value();
        Probe->RootRetired = Probe->State->Inbound->Activity()->IsRetired();
        Probe->LeafRetired = Probe->State->Server->Activity()->IsRetired();
        boost::system::error_code Error;
        Probe->State->Client->next_layer().close(Error);
        Probe->State->Upstream->close(Error);
    }

    auto RunRetirementProbe(std::shared_ptr<RetirementProbe> Probe) -> Net::awaitable<void>
    {
        auto Owner = co_await PrepareRetirementProbe(Probe);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Probe->State->Executor);
        const auto Prepared = Owner->Session()->PrepareStream(Lifetime);
        if (!Prepared)
            throw std::runtime_error("TLS relay stream was not prepared");
        auto Stream = Owner->Session()->CommitStream();
        if (!Stream)
            throw std::runtime_error("TLS relay stream was not committed");
        auto Direct = Probe->State->Server->AcquireDirectOperation();
        if (!Direct)
            throw std::runtime_error("direct operation lease was not acquired");
        Stream->reset();
        Probe->DirectHeld = Probe->State->Server->HasActiveDirectOperation();
        const auto First = co_await Owner->Retire();
        const auto Second = co_await Owner->Retire();
        Probe->FirstFailure = First.Failure;
        Probe->FirstRetired = First.Retired;
        Probe->SecondFailure = Second.Failure;
        Probe->SecondRetired = Second.Retired;
        const std::weak_ptr<Prism::Transport::RelaySessionRetirement> Weak = Owner;
        Owner.reset();
        Probe->OwnerRetained = !Weak.expired() && Probe->Storage->Pending() != 0U;
        Direct.reset();
        co_await Net::post(Probe->State->Executor, Net::use_awaitable);
        Probe->DirectReleased = !Probe->State->Server->HasActiveDirectOperation();
        Probe->OwnerRetainedAfterPost = !Weak.expired() && Probe->Storage->Pending() != 0U;
        Owner = Weak.lock();
        if (!Owner)
            throw std::runtime_error("retirement owner was lost before explicit retry");
        const auto Final = co_await Owner->Retire();
        Probe->FinalFailure = Final.Failure;
        Probe->FinalRetired = Final.Retired;
        co_await FinishRetirementProbe(Probe);
    }

    struct ProgressObserver final : Prism::Executor::ClosingProgressObserver
    {
        explicit ProgressObserver(std::shared_ptr<ProgressSignal> Value) : Signal(std::move(Value))
        {
        }

        auto OnProgress(std::uint64_t) noexcept -> void override
        {
            try
            {
                (void)Signal->try_send(boost::system::error_code{});
            }
            catch (...)
            {
            }
        }

        std::shared_ptr<ProgressSignal> Signal;
    };

    struct PostedRetryProbe final
    {
        std::shared_ptr<RetirementProbe> Common;
        Prism::Fault::Failure FirstFailure;
        Prism::Fault::Failure FinalFailure;
        bool Armed{false};
        bool DirectHeld{false};
        bool InitialFailureClear{false};
        bool FailureClearAfterRequest{false};
        bool DispatchAvailable{false};
        bool RetiredBeforeRelease{true};
        bool DirectReleased{false};
        bool PendingAfterRelease{false};
        bool RetiredAfterRequest{false};
    };

    auto WaitForPostedRetirement(std::shared_ptr<PostedRetryProbe> Probe,
        std::shared_ptr<Prism::Transport::RelaySessionRetirement> Owner) -> Net::awaitable<void>
    {
        auto Signal = std::make_shared<ProgressSignal>(Probe->Common->State->Executor, 1U);
        auto Observer = std::make_shared<ProgressObserver>(Signal);
        Probe->Common->Storage->ObserveProgress(Observer);
        Owner->RequestRetirement();
        while (!Owner->IsRetired())
        {
            boost::system::error_code Error;
            co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                throw boost::system::system_error(Error);
        }
        Probe->Common->Storage->ObserveProgress({});
        Probe->RetiredAfterRequest = Owner->IsRetired();
        Probe->FinalFailure = Owner->Failure();
    }

    auto RunPostedRetryProbe(std::shared_ptr<PostedRetryProbe> Probe) -> Net::awaitable<void>
    {
        auto Owner = co_await PrepareRetirementProbe(Probe->Common);
        auto Lifetime =
            std::make_shared<Prism::Transport::ConnectionLifetime>(Probe->Common->State->Executor);
        const auto Prepared = Owner->Session()->PrepareStream(Lifetime);
        if (!Prepared)
            throw std::runtime_error("TLS relay stream was not prepared");
        auto Stream = Owner->Session()->CommitStream();
        if (!Stream)
            throw std::runtime_error("TLS relay stream was not committed");
        auto Direct = Probe->Common->State->Server->AcquireDirectOperation();
        if (!Direct)
            throw std::runtime_error("direct operation lease was not acquired");
        Stream->reset();
        Probe->DirectHeld = Probe->Common->State->Server->HasActiveDirectOperation();
        Probe->Armed = Owner->Arm();
        Probe->InitialFailureClear = Owner->Failure().Succeeded();
        Owner->RequestRetirement();
        Probe->FailureClearAfterRequest = Owner->Failure().Succeeded();
        co_await Net::post(Probe->Common->State->Executor, Net::use_awaitable);
        Probe->FirstFailure = Owner->Failure();
        Probe->DispatchAvailable = !Owner->IsDispatchUnavailable();
        Probe->RetiredBeforeRelease = Owner->IsRetired();
        Direct.reset();
        co_await Net::post(Probe->Common->State->Executor, Net::use_awaitable);
        Probe->DirectReleased = !Probe->Common->State->Server->HasActiveDirectOperation();
        Probe->PendingAfterRelease = !Owner->IsRetired() && Probe->Common->Storage->Pending() != 0U;
        co_await WaitForPostedRetirement(Probe, Owner);
        co_await FinishRetirementProbe(Probe->Common);
    }

    TEST(StreamRelayCancellation, ProductionNativeTlsPeerCloseRetiresTransferredRoots)
    {
        auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto State = std::make_shared<Scenario>(Executor);
        Configure(State);
        State->Deadline.expires_after(std::chrono::seconds(10));
        State->Deadline.async_wait(DeadlineHandler{State});
        Net::co_spawn(Executor, RunScenario(State), ScenarioCompletion{State});
        Context->Io.run();

        ASSERT_TRUE(State->ScenarioFinished);
        ASSERT_FALSE(State->TimedOut);
        if (State->ScenarioError)
            std::rethrow_exception(State->ScenarioError);
        ASSERT_TRUE(State->NativeTlsReady);
        ASSERT_TRUE(State->PayloadMatched);
        ASSERT_TRUE(State->TransferredBeforeClose);
        ASSERT_TRUE(State->DirectBeforeClose);
        ASSERT_FALSE(State->PeerCloseError);
        ASSERT_TRUE(State->RelayFinished);
        ASSERT_EQ(State->RelayError, nullptr);
        const auto Truncated =
            static_cast<std::error_code>(Ssl::error::make_error_code(Ssl::error::stream_truncated));
        EXPECT_EQ(State->Result.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(State->Result.Failure.Native, Truncated);
        EXPECT_EQ(State->Result.DirectionFailure[0].Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(State->Result.DirectionFailure[0].Native, Truncated);
        EXPECT_EQ(State->Result.Total[1], Payload.size());
        EXPECT_FALSE(State->DirectAfterRelay);
        EXPECT_TRUE(State->InboundDrained);
        EXPECT_TRUE(State->OutboundDrained);
        EXPECT_TRUE(State->InboundRetired);
        EXPECT_TRUE(State->OutboundRetired);
        EXPECT_EQ(State->RelayBuffers->ActiveLeases(), 0U);
        Storage->Collect();
        ProcessStorage->Collect();
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
    }

    TEST(StreamRelayCancellation, TlsRetirementRetainsOwnerUntilExplicitRetry)
    {
        auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto State = std::make_shared<Scenario>(Executor);
        auto Probe = std::make_shared<RetirementProbe>();
        Probe->State = State;
        Probe->Storage = Storage;
        Configure(State);
        State->Deadline.expires_after(std::chrono::seconds(10));
        State->Deadline.async_wait(DeadlineHandler{State});
        Net::co_spawn(Executor, RunRetirementProbe(Probe), ScenarioCompletion{State});
        Context->Io.run();

        ASSERT_TRUE(State->ScenarioFinished);
        ASSERT_FALSE(State->TimedOut);
        if (State->ScenarioError)
            std::rethrow_exception(State->ScenarioError);
        EXPECT_TRUE(Probe->DirectHeld);
        EXPECT_EQ(Probe->FirstFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Probe->FirstRetired);
        EXPECT_EQ(Probe->SecondFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Probe->SecondRetired);
        EXPECT_TRUE(Probe->OwnerRetained);
        EXPECT_TRUE(Probe->DirectReleased);
        EXPECT_TRUE(Probe->OwnerRetainedAfterPost);
        EXPECT_TRUE(Probe->FinalRetired);
        EXPECT_EQ(Probe->FinalFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Probe->CloseAccepted);
        EXPECT_TRUE(Probe->RootDrained);
        EXPECT_TRUE(Probe->LeafDrained);
        EXPECT_TRUE(Probe->RootRetired);
        EXPECT_TRUE(Probe->LeafRetired);
        Storage->Collect();
        ProcessStorage->Collect();
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
    }

    TEST(StreamRelayCancellation, TlsPostedRetirementCanRetryAfterLeaseRelease)
    {
        auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto State = std::make_shared<Scenario>(Executor);
        auto Common = std::make_shared<RetirementProbe>();
        Common->State = State;
        Common->Storage = Storage;
        auto Probe = std::make_shared<PostedRetryProbe>();
        Probe->Common = Common;
        Configure(State);
        State->Deadline.expires_after(std::chrono::seconds(10));
        State->Deadline.async_wait(DeadlineHandler{State});
        Net::co_spawn(Executor, RunPostedRetryProbe(Probe), ScenarioCompletion{State});
        Context->Io.run();

        ASSERT_TRUE(State->ScenarioFinished);
        ASSERT_FALSE(State->TimedOut);
        if (State->ScenarioError)
            std::rethrow_exception(State->ScenarioError);
        EXPECT_TRUE(Probe->DirectHeld);
        EXPECT_TRUE(Probe->Armed);
        EXPECT_TRUE(Probe->InitialFailureClear);
        EXPECT_TRUE(Probe->FailureClearAfterRequest);
        EXPECT_EQ(Probe->FirstFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Probe->DispatchAvailable);
        EXPECT_FALSE(Probe->RetiredBeforeRelease);
        EXPECT_TRUE(Probe->DirectReleased);
        EXPECT_TRUE(Probe->PendingAfterRelease);
        EXPECT_TRUE(Probe->RetiredAfterRequest);
        EXPECT_EQ(Probe->FinalFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Common->CloseAccepted);
        EXPECT_TRUE(Common->RootDrained);
        EXPECT_TRUE(Common->LeafDrained);
        EXPECT_TRUE(Common->RootRetired);
        EXPECT_TRUE(Common->LeafRetired);
        Storage->Collect();
        ProcessStorage->Collect();
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
    }
} // namespace
