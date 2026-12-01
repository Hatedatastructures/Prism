#pragma once

/**
 * @file NativeReceiveHolTestSupport.hpp
 * @brief Native QUIC 接收 HOL 回归的共享测试脚手架。
 */

#include <Prism/Boundary/Contract/BoundaryDispatcher.hpp>
#include <Prism/Boundary/Quic/Connection/Registry.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <TestSupport/Prism/QuicFactory.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../../Protocols/Quic/Core/LoopbackSupport.hpp"

namespace
{
    namespace Boundary = Prism::Boundary;
    namespace Contract = Prism::Contract;
    namespace Quic = Prism::Quic;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;

    enum class PeerKind : std::uint8_t
    {
        Unknown,
        A,
        B,
    };

    enum class HolEvent : std::uint8_t
    {
        AGateStarted,
        AGateReleased,
        BReceived,
        BAccepted,
        BEcho,
        BServerDatagramReady,
        BShortStreamDone,
        DispatcherRejected,
        AClosed,
        BClosed,
        BEchoLoopStopped,
    };

    enum class ThreadSlot : std::size_t
    {
        Control,
        AOwner,
        BOwner,
        AProtocol,
        BProtocol,
        AReceive,
        BReceive,
        Count,
    };

    using SignalBus = Net::experimental::concurrent_channel<void(boost::system::error_code, HolEvent)>;

    enum class ShortStreamPhase : std::uint8_t
    {
        Open,
        Write,
        Shutdown,
        Acknowledgement,
        Complete
    };

    struct ShortStreamResult final
    {
        ShortStreamPhase Phase{ShortStreamPhase::Open};
        Prism::Fault::Failure Failure{};
        std::error_code WriteError{};
        std::size_t Written{0};
        bool ClosedBeforeAck{false};
        bool ClosedAfterAckStart{false};
        bool ClosedAfterAck{false};
        bool RetiredAfterAck{false};
        bool TimedOut{false};
        bool Completed{false};
    };

    [[nodiscard]] constexpr auto Index(const PeerKind Kind) noexcept -> std::size_t
    {
        return Kind == PeerKind::A ? 0U : 1U;
    }

    inline auto Signal(const std::shared_ptr<SignalBus>& Events, const HolEvent Event) noexcept -> void
    {
        (void)Events->try_send(boost::system::error_code{}, Event);
    }

    inline auto RunShortStream(Quic::Client& ClientValue, std::shared_ptr<SignalBus> Events,
        std::shared_ptr<ShortStreamResult> Result) -> Net::awaitable<bool>
    {
        auto Opened = co_await ClientValue.OpenUnidirectionalStream();
        if (!Opened)
        {
            Result->Failure = Opened.error();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Write;
        auto Stream = std::move(*Opened);
        const std::array<std::byte, 1> Payload{std::byte{0x5A}};
        std::error_code Error;
        const auto Written = co_await Stream->Write(Payload, Error);
        Result->Written = Written;
        Result->WriteError = Error;
        if (Error || Written != Payload.size())
        {
            (void)Stream->Close();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Shutdown;
        const auto Shutdown = co_await Stream->ShutdownWrite();
        if (!Shutdown)
        {
            Result->Failure = Shutdown.error();
            (void)Stream->Close();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Acknowledgement;
        Result->ClosedBeforeAck = Stream->IsClosed();
        auto Ack = Stream->WaitForWriteAcknowledgement();
        Result->ClosedAfterAckStart = Stream->IsClosed();
        const auto Acknowledged = co_await std::move(Ack);
        Result->ClosedAfterAck = Stream->IsClosed();
        Result->RetiredAfterAck = Stream->Activity()->IsRetired();
        (void)Stream->Close();
        if (!Acknowledged)
        {
            Result->Failure = Acknowledged.error();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Complete;
        Signal(Events, HolEvent::BShortStreamDone);
        co_return true;
    }

    [[nodiscard]] inline auto ThreadText(const std::thread::id Id) -> std::string
    {
        if (Id == std::thread::id{})
        {
            return "unset";
        }
        std::ostringstream Text;
        Text << Id;
        return Text.str();
    }

    struct ThreadObservation final
    {
        auto Record(const ThreadSlot Slot, const std::thread::id Id) -> void
        {
            const auto Position = static_cast<std::size_t>(Slot);
            std::lock_guard Lock{Mutex_};
            Threads_[Position] = Id;
        }

        [[nodiscard]] auto Get(const ThreadSlot Slot) const -> std::thread::id
        {
            const auto Position = static_cast<std::size_t>(Slot);
            std::lock_guard Lock{Mutex_};
            return Threads_[Position];
        }

    private:
        mutable std::mutex Mutex_;
        std::array<std::thread::id, static_cast<std::size_t>(ThreadSlot::Count)> Threads_{};
    };

    struct PacketProbe final
    {
        PacketProbe(const PeerKind KindValue, std::shared_ptr<SignalBus> EventsValue,
            std::shared_ptr<ThreadObservation> ThreadsValue)
            : Kind(KindValue), Events(std::move(EventsValue)), Threads(std::move(ThreadsValue))
        {
        }

        auto Handle(const Quic::ServerLifecycleEvent Event) -> void
        {
            if (Event.Stage == Quic::ServerLifecycleStage::PacketReceived)
            {
                Received.fetch_add(1U, std::memory_order_relaxed);
                Threads->Record(Kind == PeerKind::A ? ThreadSlot::AReceive : ThreadSlot::BReceive,
                    std::this_thread::get_id());
                if (Kind == PeerKind::B)
                {
                    Signal(Events, HolEvent::BReceived);
                }
            }
            else if (Event.Stage == Quic::ServerLifecycleStage::PacketAccepted)
            {
                Accepted.fetch_add(1U, std::memory_order_relaxed);
                if (Kind == PeerKind::B)
                {
                    Signal(Events, HolEvent::BAccepted);
                }
            }
            else if (Event.Stage == Quic::ServerLifecycleStage::Closed)
            {
                CloseLifecycle.fetch_add(1U, std::memory_order_relaxed);
            }
        }

        PeerKind Kind;
        std::shared_ptr<SignalBus> Events;
        std::shared_ptr<ThreadObservation> Threads;
        std::atomic<std::uint64_t> Received{0};
        std::atomic<std::uint64_t> Accepted{0};
        std::atomic<std::uint64_t> CloseLifecycle{0};
    };

    struct AReadGate final
    {
        explicit AReadGate(std::shared_ptr<SignalBus> EventsValue) : Events(std::move(EventsValue))
        {
        }

        auto Arm(const std::chrono::milliseconds Hold) -> void
        {
            {
                std::lock_guard Lock{Mutex_};
                Start = {};
                Release = {};
            }
            FireCount.store(0U, std::memory_order_release);
            HoldMilliseconds.store(Hold.count(), std::memory_order_release);
            Armed.store(true, std::memory_order_release);
        }

        auto Observe() -> void
        {
            if (!Armed.exchange(false, std::memory_order_acq_rel))
            {
                return;
            }

            const auto StartValue = Clock::now();
            {
                std::lock_guard Lock{Mutex_};
                Start = StartValue;
            }
            FireCount.fetch_add(1U, std::memory_order_release);
            Signal(Events, HolEvent::AGateStarted);

            const auto Hold = std::chrono::milliseconds(HoldMilliseconds.load(std::memory_order_acquire));
            if (Hold > std::chrono::milliseconds::zero())
            {
                std::this_thread::sleep_until(StartValue + Hold);
            }

            {
                std::lock_guard Lock{Mutex_};
                Release = Clock::now();
            }
            Signal(Events, HolEvent::AGateReleased);
        }

        [[nodiscard]] auto Started() const -> bool
        {
            std::lock_guard Lock{Mutex_};
            return Start != Clock::time_point{};
        }

        [[nodiscard]] auto Released() const -> bool
        {
            std::lock_guard Lock{Mutex_};
            return Release != Clock::time_point{};
        }

        [[nodiscard]] auto StartTime() const -> Clock::time_point
        {
            std::lock_guard Lock{Mutex_};
            return Start;
        }

        [[nodiscard]] auto ReleaseTime() const -> Clock::time_point
        {
            std::lock_guard Lock{Mutex_};
            return Release;
        }

        std::shared_ptr<SignalBus> Events;
        std::atomic<bool> Armed{false};
        std::atomic<std::uint64_t> FireCount{0};
        std::atomic<std::int64_t> HoldMilliseconds{0};

    private:
        mutable std::mutex Mutex_;
        Clock::time_point Start{};
        Clock::time_point Release{};
    };

    struct ClosedNotification final
    {
        PeerKind Kind;
        Net::any_io_executor ControlExecutor;
        std::shared_ptr<SignalBus> Events;
        std::function<void()> OnClosed;
    };

    class HolFactory final : public Contract::QuicConnectionFactory,
                             public std::enable_shared_from_this<HolFactory>
    {
    public:
        struct Options final
        {
            std::array<Udp::endpoint, 2> Peers;
            std::array<Net::any_io_executor, 2> OwnerExecutors;
            std::array<Net::any_io_executor, 2> ProtocolExecutors;
            std::array<std::shared_ptr<PacketProbe>, 2> Probes;
            std::shared_ptr<AReadGate> Gate;
            std::shared_ptr<SignalBus> Events;
            Net::any_io_executor ControlExecutor;
            std::shared_ptr<Udp::socket> Socket;
            std::shared_ptr<Contract::QuicDatagramSender> Sender;
            std::shared_ptr<Ssl::context> Tls;
        };

        explicit HolFactory(Options Value) : Value_(std::move(Value))
        {
        }

        [[nodiscard]] auto Create(Contract::QuicAcceptRequest Request)
            -> std::expected<Contract::QuicConnectionLease, Contract::ProviderFailure> override
        {
            const auto Kind = ClassifyPeer(Request.Peer);
            if (Kind == PeerKind::Unknown)
            {
                return std::unexpected(
                    Contract::ProviderFailure{Contract::ProviderError::InvalidConfiguration, {},
                        "NativeReceiveHolTest unknown client peer"});
            }
            const auto Position = Index(Kind);
            StoreConnectionId(Position, Request.ConnectionId);

            auto OnClosed = std::move(Request.OnClosed);
            Quic::ServerOptions Options;
            Options.Executor = Value_.OwnerExecutors[Position];
            Options.ProtocolExecutor = Value_.ProtocolExecutors[Position];
            Options.Socket = Value_.Socket;
            Options.LocalEndpoint = Value_.Socket->local_endpoint();
            Options.Sender = Value_.Sender;
            Options.TlsContext = Value_.Tls;
            Options.ExternalReceive = true;
            Options.ExpectedAlpn = "h3";
            Options.HandshakeTimeout = std::chrono::seconds(3);
            Options.IdleTimeout = std::chrono::seconds(10);
            Options.OnLifecycle = [Probe = Value_.Probes[Position], Gate = Value_.Gate, Kind](
                                      const Quic::ServerLifecycleEvent Event)
            {
                Probe->Handle(Event);
                if (Kind == PeerKind::A && Event.Stage == Quic::ServerLifecycleStage::PacketReceived)
                {
                    Gate->Observe();
                }
            };
            const auto WeakFactory = weak_from_this();
            Options.OnDatagram = [Notice = DatagramNotification{WeakFactory, Kind, Value_.Events}](
                                     const Quic::SharedDatagramProvider Provider)
            { return AcceptDatagram(Notice, Provider); };
            Options.OnClosed = [WeakFactory, Events = Value_.Events, Kind,
                                   ControlExecutor = Value_.ControlExecutor,
                                   OnClosed = std::move(OnClosed)]() mutable
            {
                if (const auto Factory = WeakFactory.lock())
                {
                    Factory->CloseCallbacks_[Index(Kind)].store(true, std::memory_order_release);
                    Factory->PostClosed(ClosedNotification{Kind, std::move(ControlExecutor),
                        std::move(Events), std::move(OnClosed)});
                }
            };

            const auto Server = std::make_shared<Quic::Server>(Options);
            Server->Start();
            auto OwnerReady = std::make_shared<std::promise<void>>();
            auto OwnerReadyFuture = OwnerReady->get_future();
            Net::post(Value_.OwnerExecutors[Position],
                [OwnerReady = std::move(OwnerReady)] { OwnerReady->set_value(); });
            if (OwnerReadyFuture.wait_for(std::chrono::seconds(2)) != std::future_status::ready)
            {
                return std::unexpected(Contract::ProviderFailure{Contract::ProviderError::DispatchUnavailable,
                    {}, "NativeReceiveHolTest owner executor did not start"});
            }
            StoreServer(Kind, Server);
            return Contract::QuicConnectionLease(std::make_shared<Prism::Testing::Quic::NativeOwner>(Server,
                std::move(Request.GenerationUse)));
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return false;
        }

        [[nodiscard]] auto Server(const PeerKind Kind) const -> std::shared_ptr<Quic::Server>
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return Servers_[Position];
        }

        [[nodiscard]] auto HasDatagram(const PeerKind Kind) const -> bool
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return static_cast<bool>(Datagrams_[Position]);
        }

        [[nodiscard]] auto Closed(const PeerKind Kind) const noexcept -> bool
        {
            const auto Position = Index(Kind);
            return Closed_[Position].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto CloseCallbackInvoked(const PeerKind Kind) const noexcept -> bool
        {
            return CloseCallbacks_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto CloseLifecycleObserved(const PeerKind Kind) const noexcept -> bool
        {
            return Value_.Probes[Index(Kind)]->CloseLifecycle.load(std::memory_order_acquire) != 0U;
        }

        [[nodiscard]] auto ClosePostEntered(const PeerKind Kind) const noexcept -> bool
        {
            return ClosePostEntered_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto ClosePostScheduled(const PeerKind Kind) const noexcept -> bool
        {
            return ClosePostScheduled_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto ClosePostFailed(const PeerKind Kind) const noexcept -> bool
        {
            return ClosePostFailed_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto ClosePostExecutorValid(const PeerKind Kind) const noexcept -> bool
        {
            return ClosePostExecutorValid_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto ClosePostSelfAcquired(const PeerKind Kind) const noexcept -> bool
        {
            return ClosePostSelfAcquired_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto ClosePostFailureText(const PeerKind Kind) const -> std::string
        {
            std::lock_guard Lock{Mutex_};
            return ClosePostFailureText_[Index(Kind)];
        }

        [[nodiscard]] auto CloseCompleteEntered(const PeerKind Kind) const noexcept -> bool
        {
            return CloseCompleteEntered_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto CloseCallbackCompleted(const PeerKind Kind) const noexcept -> bool
        {
            return CloseCallbackCompleted_[Index(Kind)].load(std::memory_order_acquire);
        }

        [[nodiscard]] auto TakeDatagram(const PeerKind Kind) -> Quic::SharedDatagramProvider
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            auto Result = std::move(Datagrams_[Position]);
            Datagrams_[Position].reset();
            return Result;
        }

        [[nodiscard]] auto ConnectionId(const PeerKind Kind) const -> std::vector<std::byte>
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return ConnectionIds_[Position];
        }

        [[nodiscard]] auto Peer(const PeerKind Kind) const -> Udp::endpoint
        {
            return Value_.Peers[Index(Kind)];
        }

    private:
        struct DatagramNotification final
        {
            std::weak_ptr<HolFactory> Factory;
            PeerKind Kind;
            std::shared_ptr<SignalBus> Events;
        };

        [[nodiscard]] static auto AcceptDatagram(DatagramNotification Notice,
            const Quic::SharedDatagramProvider Provider) -> std::expected<void, Prism::Fault::Failure>
        {
            const auto Factory = Notice.Factory.lock();
            if (!Factory)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            Factory->StoreDatagram(Notice.Kind, Provider);
            if (Notice.Kind == PeerKind::B)
            {
                Signal(Notice.Events, HolEvent::BServerDatagramReady);
            }
            return {};
        }

        [[nodiscard]] auto ClassifyPeer(const Udp::endpoint& Peer) const -> PeerKind
        {
            for (std::size_t Position = 0; Position < Value_.Peers.size(); ++Position)
            {
                if (Value_.Peers[Position] == Peer)
                {
                    return Position == 0U ? PeerKind::A : PeerKind::B;
                }
            }
            return PeerKind::Unknown;
        }

        auto StoreServer(const PeerKind Kind, std::shared_ptr<Quic::Server> ServerValue) -> void
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            Servers_[Position] = std::move(ServerValue);
        }

        auto StoreDatagram(const PeerKind Kind, Quic::SharedDatagramProvider Provider) -> void
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            Datagrams_[Position] = std::move(Provider);
        }

        auto StoreConnectionId(const std::size_t Position, const std::vector<std::byte>& ConnectionId) -> void
        {
            std::lock_guard Lock{Mutex_};
            ConnectionIds_[Position] = ConnectionId;
        }

        auto PostClosed(ClosedNotification Notice) -> void
        {
            const auto Position = Index(Notice.Kind);
            ClosePostEntered_[Position].store(true, std::memory_order_release);
            ClosePostExecutorValid_[Position].store(
                static_cast<bool>(Notice.ControlExecutor), std::memory_order_release);
            std::shared_ptr<HolFactory> Self;
            try
            {
                Self = shared_from_this();
                ClosePostSelfAcquired_[Position].store(true, std::memory_order_release);
            }
            catch (const std::exception& Error)
            {
                StoreClosePostFailure(Position, Error);
                return;
            }
            catch (...)
            {
                StoreClosePostFailure(Position, "unknown self exception");
                return;
            }
            try
            {
                auto Executor = Notice.ControlExecutor;
                Net::post(Executor, [Self = std::move(Self), Notice = std::move(Notice)]() mutable
                    { Self->CompleteClosed(Notice.Kind, Notice.Events, std::move(Notice.OnClosed)); });
                ClosePostScheduled_[Position].store(true, std::memory_order_release);
            }
            catch (const boost::system::system_error& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (const std::system_error& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (const std::exception& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (...)
            {
                StoreClosePostFailure(Position, "unknown post exception");
            }
        }

        auto StoreClosePostFailure(const std::size_t Position, const std::exception& Error) -> void
        {
            StoreClosePostFailure(Position, Error.what());
        }

        auto StoreClosePostFailure(const std::size_t Position, std::string Message) -> void
        {
            {
                std::lock_guard Lock{Mutex_};
                ClosePostFailureText_[Position] = std::move(Message);
            }
            ClosePostFailed_[Position].store(true, std::memory_order_release);
        }

        auto CompleteClosed(const PeerKind Kind, const std::shared_ptr<SignalBus>& Events,
            std::function<void()> OnClosed) -> void
        {
            CloseCompleteEntered_[Index(Kind)].store(true, std::memory_order_release);
            if (OnClosed)
            {
                OnClosed();
            }
            CloseCallbackCompleted_[Index(Kind)].store(true, std::memory_order_release);
            Closed_[Index(Kind)].store(true, std::memory_order_release);
            Signal(Events, Kind == PeerKind::B ? HolEvent::BClosed : HolEvent::AClosed);
        }

        Options Value_;
        mutable std::mutex Mutex_;
        std::array<std::shared_ptr<Quic::Server>, 2> Servers_{};
        std::array<Quic::SharedDatagramProvider, 2> Datagrams_{};
        std::array<std::vector<std::byte>, 2> ConnectionIds_{};
        std::array<std::atomic<bool>, 2> Closed_{};
        std::array<std::atomic<bool>, 2> CloseCallbacks_{};
        std::array<std::atomic<bool>, 2> ClosePostEntered_{};
        std::array<std::atomic<bool>, 2> ClosePostScheduled_{};
        std::array<std::atomic<bool>, 2> ClosePostFailed_{};
        std::array<std::atomic<bool>, 2> ClosePostExecutorValid_{};
        std::array<std::atomic<bool>, 2> ClosePostSelfAcquired_{};
        std::array<std::string, 2> ClosePostFailureText_{};
        std::array<std::atomic<bool>, 2> CloseCompleteEntered_{};
        std::array<std::atomic<bool>, 2> CloseCallbackCompleted_{};
    };

    struct RouterState final
    {
        explicit RouterState(std::shared_ptr<ThreadObservation> ThreadsValue)
            : Threads(std::move(ThreadsValue))
        {
        }

        auto Set(std::shared_ptr<Boundary::BoundaryDispatcher> DispatcherValue,
            std::shared_ptr<const Contract::DatagramIngressSelection> SelectionValue) -> void
        {
            std::lock_guard Lock{Mutex};
            Dispatcher = std::move(DispatcherValue);
            Selection = std::move(SelectionValue);
        }

        auto operator()(const Boundary::BoundaryPacketView& Packet) -> void
        {
            Threads->Record(ThreadSlot::Control, std::this_thread::get_id());
            std::shared_ptr<Boundary::BoundaryDispatcher> DispatcherValue;
            std::shared_ptr<const Contract::DatagramIngressSelection> SelectionValue;
            {
                std::lock_guard Lock{Mutex};
                DispatcherValue = Dispatcher;
                SelectionValue = Selection;
            }
            if (DispatcherValue)
            {
                DispatcherValue->Dispatch(Packet, std::move(SelectionValue));
            }
        }

        std::shared_ptr<ThreadObservation> Threads;
        std::mutex Mutex;
        std::shared_ptr<Boundary::BoundaryDispatcher> Dispatcher;
        std::shared_ptr<const Contract::DatagramIngressSelection> Selection;
    };

    struct IoRuntime final
    {
        explicit IoRuntime(const std::size_t ThreadCount) : Work(Net::make_work_guard(Io))
        {
            for (std::size_t Index = 0; Index < ThreadCount; ++Index)
            {
                Threads.emplace_back([this] { Io.run(); });
            }
        }

        ~IoRuntime()
        {
            Work.reset();
            Io.stop();
        }

        Net::io_context Io;
        Net::executor_work_guard<Net::io_context::executor_type> Work;
        std::vector<std::jthread> Threads;
    };
} // namespace
