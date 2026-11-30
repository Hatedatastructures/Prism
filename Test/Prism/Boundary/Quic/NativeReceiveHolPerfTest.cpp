/**
 * @file NativeReceiveHolPerfTest.cpp
 * @brief 验证或证伪跨 QUIC 连接的接收队头阻塞。
 */

#include <Prism/Boundary/Datagram/Listener.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <future>
#include <memory>
#include <span>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>

#include "NativeReceiveHolTestSupport.hpp"

namespace
{
    using boost::asio::experimental::awaitable_operators::operator&&;
    using boost::asio::experimental::awaitable_operators::operator||;

    struct ScenarioResult final
    {
        std::chrono::milliseconds Hold{0};
        bool GateStarted{false};
        bool GateReleased{false};
        bool AdvancedBeforeRelease{false};
        bool EchoBeforeRelease{false};
        bool CompletedAfterGate{false};
        bool TriggerQueued{false};
    };

    struct Harness final
    {
        std::shared_ptr<SignalBus> Events;
        std::shared_ptr<ThreadObservation> Threads;
        std::shared_ptr<AReadGate> Gate;
        std::array<std::shared_ptr<PacketProbe>, 2> Probes;
        std::shared_ptr<Boundary::DatagramListener> Listener;
        std::shared_ptr<Boundary::QuicConnectionRegistry> Registry;
        std::shared_ptr<Boundary::BoundaryDispatcher> Dispatcher;
        std::shared_ptr<Boundary::DatagramClassifier> Classifier;
        std::shared_ptr<HolFactory> Factory;
        std::shared_ptr<Quic::Client> AClient;
        std::shared_ptr<Quic::Client> BClient;
        Net::any_io_executor AOwner;
        Net::any_io_executor BOwner;
        Net::any_io_executor AProtocol;
        Net::any_io_executor BProtocol;
        Net::any_io_executor AClientExecutor;
        Net::any_io_executor BClientExecutor;
        Net::any_io_executor ControlExecutor;
        Quic::SharedDatagramProvider AClientDatagram;
        Quic::SharedDatagramProvider BClientDatagram;
        std::atomic<std::uint64_t> EchoCount{0};
        bool EchoLoopStarted{false};
        std::atomic<bool> EchoLoopDone{false};
        std::atomic<bool> EchoLoopFailed{false};
    };

    struct TestResult final
    {
        bool Handshake{false};
        bool Providers{false};
        ScenarioResult NoGate;
        std::array<ScenarioResult, 3> Held;
        bool ShortStream{false};
        bool BClosed{false};
        bool BDrained{false};
        bool NativeClosedBeforeDrain{false};
        bool CloseLifecycleBeforeDrain{false};
        bool CloseCallbackBeforeDrain{false};
        bool ClosePostBeforeDrain{false};
        bool ClosePostScheduledBeforeDrain{false};
        bool ClosePostFailedBeforeDrain{false};
        bool ClosePostExecutorValidBeforeDrain{false};
        bool ClosePostSelfAcquiredBeforeDrain{false};
        std::string ClosePostFailureBeforeDrain;
        bool CloseCompleteBeforeDrain{false};
        bool CloseCallbackCompletionBeforeDrain{false};
        bool BClosedAfterDrain{false};
        bool QueueReleased{false};
        bool AliasRemovedAfterClose{false};
        Boundary::QuicAdmissionDisposition AliasDisposition{
            Boundary::QuicAdmissionDisposition::NotHandled};
        bool AliasRemoveReturned{false};
        bool AliasCloseReceiptAccepted{false};
        std::size_t RegistrySizeAfterClose{0};
        bool ListenerDrained{false};
        std::exception_ptr Failure;
    };

    struct EchoWaitRequest final
    {
        Quic::SharedDatagramProvider Provider;
        std::shared_ptr<SignalBus> Events;
        std::atomic<std::uint64_t>& EchoCount;
        std::uint64_t Token;
        Clock::time_point Deadline;
        bool Matched{false};
        Clock::time_point ReceivedAt{};
    };

    auto WaitForTimer(Net::steady_timer& Timer) -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
    }

    auto ReceiveEvent(SignalBus& Events) -> Net::awaitable<HolEvent>
    {
        co_return co_await Events.async_receive(Net::use_awaitable);
    }

    template <typename Predicate>
    auto WaitUntil(SignalBus& Events, Predicate Done, const Clock::time_point Deadline)
        -> Net::awaitable<bool>
    {
        if (Done())
        {
            co_return true;
        }
        auto Timer = Net::steady_timer(co_await Net::this_coro::executor);
        Timer.expires_at(Deadline);
        while (!Done())
        {
            if (Clock::now() >= Deadline)
            {
                break;
            }
            Timer.expires_at(Deadline);
            co_await (ReceiveEvent(Events) || WaitForTimer(Timer));
        }
        Timer.cancel();
        co_return Done();
    }

    [[nodiscard]] auto ProbeThread() -> Net::awaitable<std::thread::id>
    {
        co_return std::this_thread::get_id();
    }

    auto CompleteListenerStart(std::promise<Boundary::DatagramStartResult> StartPromise,
        const std::exception_ptr Failure, Boundary::DatagramStartResult Started) -> void
    {
        if (Failure)
            StartPromise.set_exception(Failure);
        else
            StartPromise.set_value(std::move(Started));
    }

    struct ListenerStartup final
    {
        std::shared_ptr<Boundary::DatagramListener> Listener;
        std::shared_ptr<Boundary::DatagramClassifier> Classifier;
        std::shared_ptr<RouterState> Router;
        Net::any_io_executor ControlExecutor;
    };

    [[nodiscard]] auto StartListener(ListenerStartup Startup) -> bool
    {
        std::promise<Boundary::DatagramStartResult> StartPromise;
        auto StartFuture = StartPromise.get_future();
        Net::co_spawn(Startup.ControlExecutor,
            Startup.Listener->Start(
                Boundary::DatagramListener::StartRequest{Udp::endpoint(Net::ip::address_v4::loopback(), 0),
                    Startup.Classifier, [Router = Startup.Router](const Boundary::BoundaryPacketView& Packet)
                    { (*Router)(Packet); }, {}}),
            [StartPromise = std::move(StartPromise)](const std::exception_ptr Failure,
                Boundary::DatagramStartResult Started) mutable
            { CompleteListenerStart(std::move(StartPromise), Failure, std::move(Started)); });
        if (StartFuture.wait_for(std::chrono::seconds(3)) != std::future_status::ready)
            return false;
        return StartFuture.get().Succeeded();
    }

    [[nodiscard]] auto MakePayload(const std::uint64_t Token) -> std::array<std::byte, 32>
    {
        std::array<std::byte, 32> Payload{};
        std::memcpy(Payload.data(), &Token, sizeof(Token));
        return Payload;
    }

    [[nodiscard]] auto MakeAliasPacket(const std::span<const std::byte> ConnectionId,
        const Udp::endpoint& Peer) -> Boundary::BoundaryPacket
    {
        Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Classification.Kind = Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Boundary::DatagramRoute::UnknownCid;
        (void)Packet.Classification.ConnectionIdBytes.assign(ConnectionId.begin(), ConnectionId.end());
        return Packet;
    }

    [[nodiscard]] auto HasToken(const std::span<const std::byte> Payload, const std::uint64_t Token) noexcept
        -> bool
    {
        return Payload.size() >= sizeof(Token) && std::memcmp(Payload.data(), &Token, sizeof(Token)) == 0;
    }

    auto SendDatagram(Quic::SharedDatagramProvider Provider, const std::span<const std::byte> Payload)
        -> Net::awaitable<bool>
    {
        if (!Provider)
        {
            co_return false;
        }
        std::error_code Error;
        const auto Sent = co_await Provider->Send(Payload, Error);
        co_return !Error && Sent == Payload.size();
    }

    auto ReceiveMatchingEcho(EchoWaitRequest& Request) -> Net::awaitable<void>
    {
        if (!Request.Provider)
        {
            co_return;
        }
        std::array<std::byte, 64> Buffer{};
        while (true)
        {
            std::error_code Error;
            const auto Received = co_await Request.Provider->Receive(Buffer, Error);
            if (Error)
            {
                co_return;
            }
            if (HasToken(std::span<const std::byte>(Buffer.data(), Received), Request.Token))
            {
                Request.Matched = true;
                Request.ReceivedAt = Clock::now();
                co_return;
            }
        }
    }

    auto WaitForEcho(EchoWaitRequest& Request) -> Net::awaitable<bool>
    {
        if (!Request.Provider || Clock::now() >= Request.Deadline)
        {
            co_return false;
        }
        auto Timer = Net::steady_timer(co_await Net::this_coro::executor);
        Timer.expires_at(Request.Deadline);
        const auto Race = co_await (ReceiveMatchingEcho(Request) || WaitForTimer(Timer));
        Timer.cancel();
        if (Race.index() != 0U || !Request.Matched)
        {
            co_return false;
        }
        Request.EchoCount.fetch_add(1U, std::memory_order_release);
        Signal(Request.Events, HolEvent::BEcho);
        co_return true;
    }

    auto EchoServer(Quic::SharedDatagramProvider Provider) -> Net::awaitable<void>
    {
        std::array<std::byte, 64> Buffer{};
        while (true)
        {
            std::error_code ReceiveError;
            const auto Received = co_await Provider->Receive(Buffer, ReceiveError);
            if (ReceiveError)
            {
                break;
            }
            std::error_code SendError;
            const auto Sent =
                co_await Provider->Send(std::span<const std::byte>(Buffer.data(), Received), SendError);
            if (SendError || Sent != Received)
            {
                break;
            }
        }
    }

    auto CompleteEchoServer(const std::weak_ptr<Harness>& WeakOwner, const std::shared_ptr<SignalBus>& Events,
        const std::exception_ptr Error) -> void
    {
        if (const auto Owner = WeakOwner.lock())
        {
            Owner->EchoLoopFailed.store(static_cast<bool>(Error), std::memory_order_release);
            Owner->EchoLoopDone.store(true, std::memory_order_release);
            Signal(Events, HolEvent::BEchoLoopStopped);
        }
    }

    auto RunShortStream(Quic::Client& ClientValue, std::shared_ptr<SignalBus> Events) -> Net::awaitable<bool>
    {
        auto Opened = co_await ClientValue.OpenUnidirectionalStream();
        if (!Opened)
        {
            co_return false;
        }
        auto Stream = std::move(*Opened);
        const std::array<std::byte, 1> Payload{std::byte{0x5A}};
        std::error_code Error;
        const auto Written = co_await Stream->Write(Payload, Error);
        if (Error || Written != Payload.size())
        {
            (void)Stream->Close();
            co_return false;
        }
        const auto Shutdown = co_await Stream->ShutdownWrite();
        if (!Shutdown)
        {
            (void)Stream->Close();
            co_return false;
        }
        const auto Acknowledged = co_await Stream->WaitForWriteAcknowledgement();
        (void)Stream->Close();
        if (!Acknowledged)
        {
            co_return false;
        }
        Signal(Events, HolEvent::BShortStreamDone);
        co_return true;
    }

    auto RunShortStreamWithTimeout(Quic::Client& ClientValue, std::shared_ptr<SignalBus> Events,
        const Clock::time_point Deadline) -> Net::awaitable<bool>
    {
        auto Timer = Net::steady_timer(co_await Net::this_coro::executor);
        Timer.expires_at(Deadline);
        const auto Race = co_await (RunShortStream(ClientValue, std::move(Events)) || WaitForTimer(Timer));
        Timer.cancel();
        co_return Race.index() == 0U && std::get<0>(Race);
    }

    auto RunScenario(const std::shared_ptr<Harness>& Value, const std::chrono::milliseconds Hold,
        const std::uint64_t Token) -> Net::awaitable<ScenarioResult>
    {
        ScenarioResult Result;
        Result.Hold = Hold;
        const auto BaseAAccepted =
            Value->Probes[Index(PeerKind::A)]->Accepted.load(std::memory_order_acquire);
        const auto BaseReceived = Value->Probes[Index(PeerKind::B)]->Received.load(std::memory_order_acquire);
        const auto BaseAccepted = Value->Probes[Index(PeerKind::B)]->Accepted.load(std::memory_order_acquire);
        const auto BaseEcho = Value->EchoCount.load(std::memory_order_acquire);

        Value->Gate->Arm(Hold);
        const auto Trigger = MakePayload(Token ^ 0xA5A5A5A5A5A5A5A5ULL);
        Result.TriggerQueued = co_await SendDatagram(Value->AClientDatagram, Trigger);
        if (!Result.TriggerQueued)
        {
            co_return Result;
        }

        Result.GateStarted = co_await WaitUntil(
            *Value->Events, [Gate = Value->Gate] { return Gate->Started(); },
            Clock::now() + std::chrono::seconds(2));
        if (!Result.GateStarted)
        {
            co_return Result;
        }

        const auto GateStart = Value->Gate->StartTime();
        const auto Safety = std::min(Hold / 10, std::chrono::milliseconds(10));
        const auto BeforeReleaseDeadline = Hold > std::chrono::milliseconds::zero()
            ? GateStart + Hold - Safety
            : Clock::now() + std::chrono::seconds(2);
        const auto BQueued = co_await SendDatagram(Value->BClientDatagram, MakePayload(Token));
        EchoWaitRequest Echo{Value->BClientDatagram, Value->Events, Value->EchoCount, Token,
            BeforeReleaseDeadline};
        const auto EchoBeforeDeadline = BQueued && co_await WaitForEcho(Echo);

        const auto Advanced = [Value, BaseReceived, BaseAccepted, BaseEcho]
        {
            return Value->Probes[Index(PeerKind::B)]->Received.load(std::memory_order_acquire) >
                BaseReceived &&
                Value->Probes[Index(PeerKind::B)]->Accepted.load(std::memory_order_acquire) > BaseAccepted &&
                Value->EchoCount.load(std::memory_order_acquire) > BaseEcho;
        };

        Result.GateReleased = co_await WaitUntil(
            *Value->Events, [Gate = Value->Gate] { return Gate->Released(); },
            Clock::now() + std::chrono::seconds(2));
        Result.EchoBeforeRelease = EchoBeforeDeadline && Echo.ReceivedAt < Value->Gate->ReleaseTime();
        Result.AdvancedBeforeRelease = Result.EchoBeforeRelease && Advanced();
        if (!Echo.Matched)
        {
            Echo.Deadline = Clock::now() + std::chrono::seconds(2);
            (void)co_await WaitForEcho(Echo);
        }
        const auto AProcessed = [Value, BaseAAccepted]
        {
            return Value->Probes[Index(PeerKind::A)]->Accepted.load(std::memory_order_acquire) >
                BaseAAccepted;
        };
        Result.CompletedAfterGate = co_await WaitUntil(
            *Value->Events, [Advanced, AProcessed] { return Advanced() && AProcessed(); },
            Clock::now() + std::chrono::seconds(2));
        co_return Result;
    }

    auto Cleanup(const std::shared_ptr<Harness>& Value) -> Net::awaitable<void>
    {
        if (Value->AClient)
        {
            Value->AClient->Close();
        }
        if (Value->BClient)
        {
            Value->BClient->Close();
        }
        if (Value->Factory)
        {
            if (const auto A = Value->Factory->Server(PeerKind::A))
            {
                A->Close();
            }
            if (const auto B = Value->Factory->Server(PeerKind::B))
            {
                B->Close();
            }
        }

        if (Value->AClient)
        {
            (void)co_await Value->AClient->Drain();
        }
        if (Value->BClient)
        {
            (void)co_await Value->BClient->Drain();
        }
        if (Value->Factory)
        {
            if (const auto A = Value->Factory->Server(PeerKind::A))
            {
                (void)co_await A->Drain();
                (void)co_await WaitUntil(
                    *Value->Events, [Value] { return Value->Factory->Closed(PeerKind::A); },
                    Clock::now() + std::chrono::seconds(2));
            }
            if (const auto B = Value->Factory->Server(PeerKind::B))
            {
                (void)co_await B->Drain();
                (void)co_await WaitUntil(
                    *Value->Events, [Value] { return Value->Factory->Closed(PeerKind::B); },
                    Clock::now() + std::chrono::seconds(2));
            }
            if (Value->EchoLoopStarted)
            {
                (void)co_await WaitUntil(
                    *Value->Events, [Value] { return Value->EchoLoopDone.load(std::memory_order_acquire); },
                    Clock::now() + std::chrono::seconds(2));
            }
        }
        if (Value->Registry)
        {
            co_await Net::co_spawn(
                Value->ControlExecutor,
                [Registry = Value->Registry]() -> Net::awaitable<void>
                {
                    (void)Registry->Close();
                    co_return;
                },
                Net::use_awaitable);
        }
        if (Value->Listener)
        {
            Value->Listener->Stop(Boundary::DatagramListener::StopRequest{});
            (void)co_await Value->Listener->Drain();
        }
    }

    auto RunTest(const std::shared_ptr<Harness>& Value) -> Net::awaitable<TestResult>
    {
        TestResult Result;
        try
        {
            Value->AClient->Start();
            Value->BClient->Start();
            const auto Handshake =
                co_await (Value->AClient->WaitHandshake() && Value->BClient->WaitHandshake());
            Result.Handshake = std::get<0>(Handshake) && std::get<1>(Handshake);
            if (!Result.Handshake)
            {
                co_await Cleanup(Value);
                co_return Result;
            }

            Result.Providers = co_await WaitUntil(
                *Value->Events,
                [Value]
                {
                    return Value->Factory->HasDatagram(PeerKind::A) &&
                        Value->Factory->HasDatagram(PeerKind::B);
                },
                Clock::now() + std::chrono::seconds(2));
            if (!Result.Providers)
            {
                co_await Cleanup(Value);
                co_return Result;
            }

            Value->Threads->Record(ThreadSlot::AOwner,
                co_await Net::co_spawn(Value->AOwner, ProbeThread(), Net::use_awaitable));
            Value->Threads->Record(ThreadSlot::BOwner,
                co_await Net::co_spawn(Value->BOwner, ProbeThread(), Net::use_awaitable));
            Value->Threads->Record(ThreadSlot::AProtocol,
                co_await Net::co_spawn(Value->AProtocol, ProbeThread(), Net::use_awaitable));
            Value->Threads->Record(ThreadSlot::BProtocol,
                co_await Net::co_spawn(Value->BProtocol, ProbeThread(), Net::use_awaitable));

            Value->AClientDatagram = Value->AClient->Datagram();
            Value->BClientDatagram = Value->BClient->Datagram();
            auto BServerDatagram = Value->Factory->TakeDatagram(PeerKind::B);
            const std::weak_ptr<Quic::DatagramProvider> BServerWeak = BServerDatagram;
            const auto WeakOwner = std::weak_ptr<Harness>(Value);
            Value->EchoLoopStarted = true;
            Net::co_spawn(Value->BProtocol, EchoServer(BServerDatagram),
                [WeakOwner, Events = Value->Events](const std::exception_ptr Error)
                { CompleteEchoServer(WeakOwner, Events, Error); });
            BServerDatagram.reset();

            Result.NoGate = co_await RunScenario(Value, std::chrono::milliseconds(0), 1U);
            constexpr std::array Delays{std::chrono::milliseconds(50), std::chrono::milliseconds(200),
                std::chrono::milliseconds(500)};
            std::uint64_t Token = 2U;
            for (std::size_t Position = 0; Position < Result.Held.size(); ++Position)
            {
                Result.Held[Position] = co_await RunScenario(Value, Delays[Position], Token++);
            }

            Result.ShortStream = co_await RunShortStreamWithTimeout(*Value->BClient, Value->Events,
                Clock::now() + std::chrono::seconds(2));

            const auto B = Value->Factory->Server(PeerKind::B);
            B->Close();
            Result.BClosed = co_await WaitUntil(
                *Value->Events, [Value] { return Value->Factory->Closed(PeerKind::B); },
                Clock::now() + std::chrono::seconds(2));
            Result.NativeClosedBeforeDrain = B->Health().Closed;
            Result.CloseLifecycleBeforeDrain = Value->Factory->CloseLifecycleObserved(PeerKind::B);
            Result.CloseCallbackBeforeDrain = Value->Factory->CloseCallbackInvoked(PeerKind::B);
            Result.ClosePostBeforeDrain = Value->Factory->ClosePostEntered(PeerKind::B);
            Result.ClosePostScheduledBeforeDrain = Value->Factory->ClosePostScheduled(PeerKind::B);
            Result.ClosePostFailedBeforeDrain = Value->Factory->ClosePostFailed(PeerKind::B);
            Result.ClosePostExecutorValidBeforeDrain = Value->Factory->ClosePostExecutorValid(PeerKind::B);
            Result.ClosePostSelfAcquiredBeforeDrain = Value->Factory->ClosePostSelfAcquired(PeerKind::B);
            Result.ClosePostFailureBeforeDrain = Value->Factory->ClosePostFailureText(PeerKind::B);
            Result.CloseCompleteBeforeDrain = Value->Factory->CloseCompleteEntered(PeerKind::B);
            Result.CloseCallbackCompletionBeforeDrain =
                Value->Factory->CloseCallbackCompleted(PeerKind::B);
            const auto BDrain = co_await B->Drain();
            Result.BDrained = BDrain && B->IsRetired();
            Result.BClosedAfterDrain = Value->Factory->Closed(PeerKind::B);
            const auto EchoLoopStopped = co_await WaitUntil(
                *Value->Events, [Value] { return Value->EchoLoopDone.load(std::memory_order_acquire); },
                Clock::now() + std::chrono::seconds(2));
            Result.QueueReleased = EchoLoopStopped &&
                !Value->EchoLoopFailed.load(std::memory_order_acquire) && BServerWeak.expired();

            const auto BConnectionId = Value->Factory->ConnectionId(PeerKind::B);
            const auto Alias = MakeAliasPacket(BConnectionId, Value->Factory->Peer(PeerKind::B));
            Result.AliasDisposition = Value->Registry->TryHandleKnown(Alias);
            Result.AliasRemoveReturned = Value->Registry->Remove(BConnectionId);
            Result.AliasCloseReceiptAccepted = Value->Registry->OnOwnerClosed(BConnectionId);
            Result.RegistrySizeAfterClose = Value->Registry->Size();
            Result.AliasRemovedAfterClose =
                Result.AliasDisposition == Boundary::QuicAdmissionDisposition::NotHandled &&
                !Result.AliasRemoveReturned && !Result.AliasCloseReceiptAccepted &&
                Result.RegistrySizeAfterClose == 2U;

            Value->AClient->Close();
            Value->BClient->Close();
            if (const auto A = Value->Factory->Server(PeerKind::A))
            {
                A->Close();
            }
            (void)co_await Value->AClient->Drain();
            (void)co_await Value->BClient->Drain();
            if (const auto A = Value->Factory->Server(PeerKind::A))
            {
                (void)co_await A->Drain();
                (void)co_await WaitUntil(
                    *Value->Events, [Value] { return Value->Factory->Closed(PeerKind::A); },
                    Clock::now() + std::chrono::seconds(2));
            }
            co_await Net::co_spawn(
                Value->ControlExecutor,
                [Registry = Value->Registry]() -> Net::awaitable<void>
                {
                    (void)Registry->Close();
                    co_return;
                },
                Net::use_awaitable);
            Value->Listener->Stop(Boundary::DatagramListener::StopRequest{});
            const auto ListenerDrain = co_await Value->Listener->Drain();
            Result.ListenerDrained = ListenerDrain.Completed;
        }
        catch (...)
        {
            Result.Failure = std::current_exception();
        }
        if (Result.Failure)
            co_await Cleanup(Value);
        co_return Result;
    }

    struct HolTestOutcome final
    {
        using ThreadIds = std::array<std::thread::id, static_cast<std::size_t>(ThreadSlot::Count)>;

        bool SetupSucceeded{false};
        TestResult Result;
        ThreadIds Threads{};
    };

    [[nodiscard]] auto SnapshotThreads(const std::shared_ptr<ThreadObservation>& Threads)
        -> HolTestOutcome::ThreadIds
    {
        HolTestOutcome::ThreadIds Result{};
        for (std::size_t Position = 0; Position < Result.size(); ++Position)
            Result[Position] = Threads->Get(static_cast<ThreadSlot>(Position));
        return Result;
    }

    [[nodiscard]] auto RunHolTest() -> HolTestOutcome
    {
        auto ServerTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        ConfigureH3Tls(*ServerTls, *ClientTls);

        IoRuntime Control(1);
        IoRuntime Clients(2);
        IoRuntime Owners(2);
        IoRuntime Protocols(2);
        Net::io_context TestIo;
        auto Threads = std::make_shared<ThreadObservation>();
        auto Events = std::make_shared<SignalBus>(TestIo.get_executor(), 64);
        auto AProbe = std::make_shared<PacketProbe>(PeerKind::A, Events, Threads);
        auto BProbe = std::make_shared<PacketProbe>(PeerKind::B, Events, Threads);
        auto Gate = std::make_shared<AReadGate>(Events);
        auto Router = std::make_shared<RouterState>(Threads);
        auto Classifier = std::make_shared<Boundary::DatagramClassifier>();
        auto Listener = std::make_shared<Boundary::DatagramListener>(Control.Io.get_executor());
        HolTestOutcome Outcome;
        Outcome.SetupSucceeded =
            StartListener(ListenerStartup{Listener, Classifier, Router, Control.Io.get_executor()});
        if (!Outcome.SetupSucceeded)
            return Outcome;

        auto AOwner = Net::make_strand(Owners.Io);
        auto BOwner = Net::make_strand(Owners.Io);
        auto AProtocol = Net::make_strand(Protocols.Io);
        auto BProtocol = Net::make_strand(Protocols.Io);
        auto AClientExecutor = Net::make_strand(Clients.Io);
        auto BClientExecutor = Net::make_strand(Clients.Io);
        auto AClientSocket =
            std::make_shared<Udp::socket>(AClientExecutor, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto BClientSocket =
            std::make_shared<Udp::socket>(BClientExecutor, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Factory = std::make_shared<HolFactory>(
            HolFactory::Options{std::array{AClientSocket->local_endpoint(), BClientSocket->local_endpoint()},
                std::array<Net::any_io_executor, 2>{AOwner, BOwner},
                std::array<Net::any_io_executor, 2>{AProtocol, BProtocol}, std::array{AProbe, BProbe}, Gate,
                Events, Control.Io.get_executor(), Listener->SharedSocket(), Listener->SharedSender(),
                ServerTls});
        auto Budget = std::make_shared<Boundary::QuicAdmissionBudget>(Boundary::QuicAdmissionBudgetLimits{});
        auto Registry = std::make_shared<Boundary::QuicConnectionRegistry>(
            Boundary::QuicConnectionRegistry::Options{{}, Budget});
        auto DispatcherOptions = Boundary::BoundaryDispatcher::Options{};
        DispatcherOptions.QuicAdmission =
            [Registry](const Boundary::BoundaryPacketView& Packet,
                const std::shared_ptr<const Contract::QuicIngressBindingSnapshot>& Ingress)
        { return Registry->Handle(Packet, Ingress); };
        DispatcherOptions.QuicKnown = [Registry](const Boundary::BoundaryPacketView& Packet)
        { return Registry->TryHandleKnown(Packet); };
        auto Dispatcher = std::make_shared<Boundary::BoundaryDispatcher>(std::move(DispatcherOptions));
        auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
        Router->Set(Dispatcher, Prism::Testing::Quic::MakeSelection(Ingress));

        auto AClientOptions = Quic::ClientOptions{};
        AClientOptions.Executor = AClientExecutor;
        AClientOptions.ProtocolExecutor = AClientExecutor;
        AClientOptions.Socket = AClientSocket;
        AClientOptions.Peer = Listener->LocalEndpoint();
        AClientOptions.TlsContext = ClientTls;
        AClientOptions.ServerName = "localhost";
        AClientOptions.HandshakeTimeout = std::chrono::seconds(3);
        AClientOptions.IdleTimeout = std::chrono::seconds(10);
        auto AClient = std::make_shared<Quic::Client>(AClientOptions);
        auto BClientOptions = AClientOptions;
        BClientOptions.Executor = BClientExecutor;
        BClientOptions.ProtocolExecutor = BClientExecutor;
        BClientOptions.Socket = BClientSocket;
        auto BClient = std::make_shared<Quic::Client>(BClientOptions);

        auto Value = std::make_shared<Harness>();
        Value->Events = Events;
        Value->Threads = Threads;
        Value->Gate = Gate;
        Value->Probes = {AProbe, BProbe};
        Value->Listener = Listener;
        Value->Registry = Registry;
        Value->Dispatcher = Dispatcher;
        Value->Classifier = Classifier;
        Value->Factory = Factory;
        Value->AClient = AClient;
        Value->BClient = BClient;
        Value->AOwner = AOwner;
        Value->BOwner = BOwner;
        Value->AProtocol = AProtocol;
        Value->BProtocol = BProtocol;
        Value->AClientExecutor = AClientExecutor;
        Value->BClientExecutor = BClientExecutor;
        Value->ControlExecutor = Control.Io.get_executor();

        Net::co_spawn(TestIo, RunTest(Value),
            [&Outcome, &TestIo](const std::exception_ptr Failure, TestResult ValueResult)
            {
                Outcome.Result = std::move(ValueResult);
                if (Failure && !Outcome.Result.Failure)
                    Outcome.Result.Failure = Failure;
                TestIo.stop();
            });
        TestIo.run();
        Outcome.Threads = SnapshotThreads(Threads);
        return Outcome;
    }

    auto ExpectHolResult(const HolTestOutcome& Outcome) -> void
    {
        const auto& Result = Outcome.Result;
        ASSERT_FALSE(Result.Failure) << "coroutine failure";
        ASSERT_TRUE(Result.Handshake);
        ASSERT_TRUE(Result.Providers);
        EXPECT_TRUE(Result.NoGate.GateStarted);
        EXPECT_TRUE(Result.NoGate.GateReleased);
        EXPECT_TRUE(Result.NoGate.CompletedAfterGate);
        for (const auto& Scenario : Result.Held)
        {
            EXPECT_TRUE(Scenario.GateStarted) << Scenario.Hold.count() << "ms";
            EXPECT_TRUE(Scenario.GateReleased) << Scenario.Hold.count() << "ms";
            EXPECT_TRUE(Scenario.EchoBeforeRelease) << Scenario.Hold.count() << "ms";
            EXPECT_TRUE(Scenario.AdvancedBeforeRelease) << Scenario.Hold.count() << "ms";
            EXPECT_TRUE(Scenario.CompletedAfterGate) << Scenario.Hold.count() << "ms";
        }
        EXPECT_TRUE(Result.ShortStream);
        EXPECT_TRUE(Result.BClosed)
            << "native_closed_before_drain=" << Result.NativeClosedBeforeDrain
            << " close_lifecycle_before_drain=" << Result.CloseLifecycleBeforeDrain
            << " close_callback_before_drain=" << Result.CloseCallbackBeforeDrain
            << " close_post_before_drain=" << Result.ClosePostBeforeDrain
            << " close_post_scheduled_before_drain=" << Result.ClosePostScheduledBeforeDrain
            << " close_post_failed_before_drain=" << Result.ClosePostFailedBeforeDrain
            << " close_post_executor_valid_before_drain=" << Result.ClosePostExecutorValidBeforeDrain
            << " close_post_self_acquired_before_drain=" << Result.ClosePostSelfAcquiredBeforeDrain
            << " close_post_failure_before_drain=\"" << Result.ClosePostFailureBeforeDrain << "\""
            << " close_complete_before_drain=" << Result.CloseCompleteBeforeDrain
            << " close_callback_completed_before_drain=" << Result.CloseCallbackCompletionBeforeDrain
            << " closed_after_drain=" << Result.BClosedAfterDrain;
        EXPECT_TRUE(Result.BDrained);
        EXPECT_TRUE(Result.QueueReleased);
        EXPECT_TRUE(Result.AliasRemovedAfterClose)
            << "alias_disposition=" << static_cast<int>(Result.AliasDisposition)
            << " alias_remove_returned=" << Result.AliasRemoveReturned
            << " alias_close_receipt_accepted=" << Result.AliasCloseReceiptAccepted
            << " registry_size_after_close=" << Result.RegistrySizeAfterClose;
        EXPECT_TRUE(Result.ListenerDrained);

        testing::Test::RecordProperty("control_executor_thread", ThreadText(Outcome.Threads[0]));
        testing::Test::RecordProperty("a_owner_executor_thread", ThreadText(Outcome.Threads[1]));
        testing::Test::RecordProperty("b_owner_executor_thread", ThreadText(Outcome.Threads[2]));
        testing::Test::RecordProperty("a_protocol_executor_thread", ThreadText(Outcome.Threads[3]));
        testing::Test::RecordProperty("b_protocol_executor_thread", ThreadText(Outcome.Threads[4]));
        testing::Test::RecordProperty("a_packet_received_thread", ThreadText(Outcome.Threads[5]));
        testing::Test::RecordProperty("b_packet_received_thread", ThreadText(Outcome.Threads[6]));
    }
} // namespace

TEST(QuicReceiveHolPerfTest, BContinuesWhileAReadIsHeld)
{
    const auto Outcome = RunHolTest();
    ASSERT_TRUE(Outcome.SetupSucceeded);
    ExpectHolResult(Outcome);
}
