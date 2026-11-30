/** @file FacadeAllocatorLifetimeTest.cpp @brief TLS facade 关联分配器的完成与退休验证。 */
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "TlsPathCostSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsPathCost;
    namespace Transport = Prism::Transport;
    using Net::experimental::awaitable_operators::operator&&;

    struct AllocationTrace final
    {
        std::atomic<std::size_t> Allocations{0};
        std::atomic<std::size_t> Deallocations{0};
        std::atomic<std::size_t> Outstanding{0};
        std::atomic<std::size_t> StateDestructions{0};
        std::atomic<bool> DestroyedWithOutstanding{false};
    };

    struct AllocatorState final
    {
        explicit AllocatorState(std::shared_ptr<AllocationTrace> Value) : Trace(std::move(Value))
        {
        }

        ~AllocatorState()
        {
            if (Trace->Outstanding.load() != 0)
                Trace->DestroyedWithOutstanding.store(true);
            Trace->StateDestructions.fetch_add(1);
        }

        std::shared_ptr<AllocationTrace> Trace;
    };

    /** @brief 每个重绑定副本均拥有状态；观察者只持有 Trace 和状态的 weak_ptr。 */
    template <class Type>
    struct TrackingAllocator final
    {
        using value_type = Type;

        explicit TrackingAllocator(std::shared_ptr<AllocatorState> Value) noexcept : State(std::move(Value))
        {
        }

        template <class Other>
        TrackingAllocator(const TrackingAllocator<Other>& Value) noexcept : State(Value.State)
        {
        }

        [[nodiscard]] auto allocate(const std::size_t Count) -> Type*
        {
            auto* Pointer = std::allocator<Type>{}.allocate(Count);
            State->Trace->Allocations.fetch_add(1);
            State->Trace->Outstanding.fetch_add(1);
            return Pointer;
        }

        auto deallocate(Type* Pointer, const std::size_t Count) noexcept -> void
        {
            const auto Owner = State;
            std::allocator<Type>{}.deallocate(Pointer, Count);
            Owner->Trace->Deallocations.fetch_add(1);
            Owner->Trace->Outstanding.fetch_sub(1);
        }

        template <class Other>
        [[nodiscard]] auto operator==(const TrackingAllocator<Other>& Value) const noexcept -> bool
        {
            return State == Value.State;
        }

        std::shared_ptr<AllocatorState> State;
    };

    using Strand = Net::strand<Net::any_io_executor>;
    using WorkGuard = Net::executor_work_guard<Net::io_context::executor_type>;

    struct Endpoint final
    {
        std::shared_ptr<Transport::Reliable> Carrier;
        std::shared_ptr<Transport::TlsStream> Stream;
        std::optional<Prism::Transmission::ControlResult> Close;
        std::optional<Prism::Transmission::ControlResult> TlsDrain;
        std::optional<Prism::Transmission::ControlResult> CarrierDrain;
        std::exception_ptr CloseException;
        std::exception_ptr TlsDrainException;
        std::exception_ptr CarrierDrainException;
        bool CloseAttempted{false};
        bool TlsRetired{false};
        bool CarrierRetired{false};
        bool SocketClosed{false};
    };

    enum class ScenarioKind
    {
        QueuedCancellation,
        SuccessfulRead,
    };

    struct Scenario final : std::enable_shared_from_this<Scenario>
    {
        Scenario();
        auto StartRead() -> void;
        auto ReadCompleted(boost::system::error_code Error, std::size_t Bytes) -> void;
        auto StartDeadline() -> void;
        auto DeadlineCompleted(boost::system::error_code Error) -> void;
        auto CloseBoth() noexcept -> void;
        [[nodiscard]] auto SafelyDrained() const noexcept -> bool;

        std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
        std::shared_ptr<Prism::Executor::ContextOwner> Context;
        Strand Worker;
        Strand User;
        Cost::TlsContexts Contexts;
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReadDone;
        Net::steady_timer Deadline;
        Net::cancellation_signal Cancellation;
        Endpoint Server;
        Endpoint Peer;
        std::shared_ptr<AllocationTrace> Trace{std::make_shared<AllocationTrace>()};
        std::weak_ptr<AllocatorState> Allocator;
        std::array<std::byte, 1> Buffer{};
        std::array<std::byte, 1> Payload{std::byte{0x5A}};
        std::exception_ptr Failure;
        std::exception_ptr CallbackFailure;
        std::exception_ptr UnexpectedFailure;
        std::exception_ptr DeadlineCancelException;
        std::exception_ptr DeadlineWakeException;
        boost::system::error_code ReadError;
        std::size_t ReadBytes{0};
        std::size_t WrittenBytes{0};
        std::size_t CompletionCount{0};
        std::size_t CompletionsBeforeRun{0};
        std::size_t OutstandingAfterSubmit{0};
        std::size_t StorageBefore{0};
        bool Submitted{false};
        bool AllocatorAliveAfterSubmit{false};
        bool QueuedActiveBeforeRun{false};
        bool CancellationSlotInstalled{false};
        bool OnUserExecutor{true};
        bool WakeSent{false};
        bool HandshakeComplete{false};
        bool PeerVerified{false};
        bool TimedOut{false};
        bool Finished{false};
    };

    Scenario::Scenario()
        : Storage(std::make_shared<Prism::Executor::ClosingStorage>()),
          Context(Prism::Executor::ContextOwner::Create(Storage)), Worker(Context->Io.get_executor()),
          User(Context->Io.get_executor()), ReadDone(Worker, 1), Deadline(Worker)
    {
        auto Sockets = Cost::ConnectLoopback(Worker);
        Server.Carrier = std::make_shared<Transport::Reliable>(std::move(Sockets.Server));
        Peer.Carrier = std::make_shared<Transport::Reliable>(std::move(Sockets.Peer));
        Server.Stream =
            std::make_shared<Transport::TlsStream>(Transport::Connector(Server.Carrier), Contexts.Server);
        Peer.Stream =
            std::make_shared<Transport::TlsStream>(Transport::Connector(Peer.Carrier), Contexts.Client);
        if (SSL_set1_host(Peer.Stream->native_handle(), "localhost") != 1)
            throw std::runtime_error("could not set TLS peer hostname");
        StorageBefore = Storage->Pending();
    }

    auto Scenario::StartRead() -> void
    {
        auto Owner = std::make_shared<AllocatorState>(Trace);
        Allocator = Owner;
        Server.Stream->async_read_some(Net::buffer(Buffer),
            Net::bind_allocator(TrackingAllocator<std::byte>(Owner),
                Net::bind_cancellation_slot(Cancellation.slot(),
                    Net::bind_executor(User,
                        [Self = shared_from_this()](boost::system::error_code Error, std::size_t Bytes)
                        { Self->ReadCompleted(Error, Bytes); }))));
        Submitted = true;
        Owner.reset();
        OutstandingAfterSubmit = Trace->Outstanding.load();
        AllocatorAliveAfterSubmit = !Allocator.expired();
    }

    auto Scenario::ReadCompleted(boost::system::error_code Error, const std::size_t Bytes) -> void
    {
        ++CompletionCount;
        OnUserExecutor = OnUserExecutor && User.running_in_this_thread();
        ReadError = Error;
        ReadBytes = Bytes;
        try
        {
            WakeSent = ReadDone.try_send(boost::system::error_code{});
            if (!WakeSent)
                ReadDone.close();
        }
        catch (...)
        {
            CallbackFailure = std::current_exception();
            try
            {
                ReadDone.close();
            }
            catch (...)
            {
                DeadlineWakeException = std::current_exception();
            }
        }
    }

    auto CloseEndpoint(Endpoint& Value) noexcept -> void
    {
        if (Value.CloseAttempted)
            return;
        Value.CloseAttempted = true;
        try
        {
            Value.Close = Value.Carrier->Close();
        }
        catch (...)
        {
            Value.CloseException = std::current_exception();
        }
    }

    auto Scenario::CloseBoth() noexcept -> void
    {
        CloseEndpoint(Server);
        CloseEndpoint(Peer);
    }

    auto Scenario::StartDeadline() -> void
    {
        Deadline.expires_after(std::chrono::seconds(15));
        Deadline.async_wait([Self = shared_from_this()](const boost::system::error_code Error)
            { Self->DeadlineCompleted(Error); });
    }

    auto Scenario::DeadlineCompleted(const boost::system::error_code Error) -> void
    {
        if (Error == Net::error::operation_aborted)
            return;
        if (Error)
        {
            try
            {
                throw boost::system::system_error(Error);
            }
            catch (...)
            {
                DeadlineWakeException = std::current_exception();
            }
        }
        TimedOut = true;
        CloseBoth();
        try
        {
            ReadDone.close();
        }
        catch (...)
        {
            if (!DeadlineWakeException)
                DeadlineWakeException = std::current_exception();
        }
    }

    [[nodiscard]] auto IsDrained(const Endpoint& Value) noexcept -> bool
    {
        return Value.TlsDrain && Value.TlsDrain->has_value() && Value.TlsRetired && Value.CarrierDrain &&
            Value.CarrierDrain->has_value() && Value.CarrierRetired && Value.SocketClosed;
    }

    auto Scenario::SafelyDrained() const noexcept -> bool
    {
        return IsDrained(Server) && IsDrained(Peer);
    }

    /** @brief 等待一端 TLS 的真实活动退出，记录回执和异常。 */
    auto DrainTls(Endpoint& Value) -> Net::awaitable<void>
    {
        try
        {
            const auto Activity = Value.Stream->Activity();
            Value.TlsDrain = co_await Activity->Drain();
            Value.TlsRetired = Activity->IsRetired();
        }
        catch (...)
        {
            Value.TlsDrainException = std::current_exception();
        }
    }

    /** @brief 等待一端 carrier 的真实活动退出，记录回执和异常。 */
    auto DrainCarrier(Endpoint& Value) -> Net::awaitable<void>
    {
        try
        {
            const auto Activity = Value.Carrier->Activity();
            Value.CarrierDrain = co_await Activity->Drain();
            Value.CarrierRetired = Activity->IsRetired();
            Value.SocketClosed = !Value.Carrier->IsOpen();
        }
        catch (...)
        {
            Value.CarrierDrainException = std::current_exception();
        }
    }

    auto RunSuccessfulRead(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        co_await (State->Server.Stream->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            State->Peer.Stream->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        auto* Server = State->Server.Stream->native_handle();
        auto* Client = State->Peer.Stream->native_handle();
        State->HandshakeComplete = SSL_is_init_finished(Server) == 1 && SSL_is_init_finished(Client) == 1;
        State->PeerVerified = SSL_get_verify_result(Client) == X509_V_OK;
        if (!State->HandshakeComplete || !State->PeerVerified)
            throw std::runtime_error("TLS handshake or peer verification failed");
        State->StartRead();
        State->WrittenBytes =
            co_await State->Peer.Stream->async_write_some(Net::buffer(State->Payload), Net::use_awaitable);
        co_await State->ReadDone.async_receive(Net::use_awaitable);
    }

    auto RunScenario(std::shared_ptr<Scenario> State, const ScenarioKind Kind) -> Net::awaitable<void>
    {
        try
        {
            if (State->Failure)
                std::rethrow_exception(State->Failure);
            if (Kind == ScenarioKind::QueuedCancellation)
                co_await State->ReadDone.async_receive(Net::use_awaitable);
            else
                co_await RunSuccessfulRead(State);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
        if (!State->Failure && !State->TimedOut)
        {
            co_await (DrainTls(State->Server) && DrainTls(State->Peer));
            State->CloseBoth();
            co_await (DrainCarrier(State->Server) && DrainCarrier(State->Peer));
            co_return;
        }
        State->CloseBoth();
        co_await (DrainTls(State->Server) && DrainTls(State->Peer) && DrainCarrier(State->Server) &&
            DrainCarrier(State->Peer));
    }

    auto ExpectControlResult(const char* Name,
        const std::optional<Prism::Transmission::ControlResult>& Result) -> void
    {
        if (!Result)
        {
            ADD_FAILURE() << Name << " was not returned";
            return;
        }
        if (!Result->has_value())
        {
            const auto& Failure = Result->error();
            ADD_FAILURE() << Name << " failed: code=" << static_cast<unsigned>(Failure.Code)
                          << ", native=" << Failure.Native.category().name() << ":" << Failure.Native.value();
        }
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

    auto ExpectEndpoint(const char* Name, const Endpoint& Value) -> void
    {
        SCOPED_TRACE(Name);
        EXPECT_TRUE(Value.CloseAttempted);
        EXPECT_FALSE(Value.CloseException) << ExceptionText(Value.CloseException);
        EXPECT_FALSE(Value.TlsDrainException) << ExceptionText(Value.TlsDrainException);
        EXPECT_FALSE(Value.CarrierDrainException) << ExceptionText(Value.CarrierDrainException);
        ExpectControlResult("Close", Value.Close);
        ExpectControlResult("TLS Drain", Value.TlsDrain);
        ExpectControlResult("carrier Drain", Value.CarrierDrain);
        EXPECT_TRUE(Value.TlsRetired);
        EXPECT_TRUE(Value.CarrierRetired);
        EXPECT_TRUE(Value.SocketClosed);
    }

    /** @brief 无法证实退休时保留 work guard，由外部测试进程上限判失败。 */
    auto ScenarioFinished(std::shared_ptr<Scenario> State, std::exception_ptr Error, WorkGuard& Guard) -> void
    {
        State->UnexpectedFailure = std::move(Error);
        if (State->UnexpectedFailure || !State->SafelyDrained())
        {
            State->CloseBoth();
            ADD_FAILURE() << "scenario failed before both endpoints were safely drained: "
                          << ExceptionText(State->UnexpectedFailure);
            ExpectEndpoint("server", State->Server);
            ExpectEndpoint("peer", State->Peer);
            return;
        }
        State->Finished = true;
        try
        {
            (void)State->Deadline.cancel();
        }
        catch (...)
        {
            State->DeadlineCancelException = std::current_exception();
        }
        Guard.reset();
    }

    auto StartQueuedCancellation(const std::shared_ptr<Scenario>& State) -> void
    {
        try
        {
            State->StartRead();
            State->QueuedActiveBeforeRun = !State->Server.Stream->IsIdle();
            State->CancellationSlotInstalled = State->Cancellation.slot().has_handler();
            State->CompletionsBeforeRun = State->CompletionCount;
            State->Cancellation.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
    }

    auto ExpectTrace(const Scenario& State) -> void
    {
        EXPECT_TRUE(State.Submitted);
        EXPECT_GT(State.OutstandingAfterSubmit, 0U);
        EXPECT_TRUE(State.AllocatorAliveAfterSubmit);
        EXPECT_TRUE(State.Allocator.expired());
        EXPECT_GT(State.Trace->Allocations.load(), 0U);
        EXPECT_EQ(State.Trace->Allocations.load(), State.Trace->Deallocations.load());
        EXPECT_EQ(State.Trace->Outstanding.load(), 0U);
        EXPECT_EQ(State.Trace->StateDestructions.load(), 1U);
        EXPECT_FALSE(State.Trace->DestroyedWithOutstanding.load());
        EXPECT_EQ(State.CompletionCount, 1U);
        EXPECT_TRUE(State.OnUserExecutor);
        EXPECT_TRUE(State.WakeSent);
        EXPECT_FALSE(State.CallbackFailure) << ExceptionText(State.CallbackFailure);
    }

    auto RunCase(const ScenarioKind Kind) -> void
    {
        const auto State = std::make_shared<Scenario>();
        WorkGuard Guard(State->Context->Io.get_executor());
        try
        {
            State->StartDeadline();
            Net::co_spawn(State->Worker, RunScenario(State, Kind), [State, &Guard](std::exception_ptr Error)
                { ScenarioFinished(State, std::move(Error), Guard); });
            if (Kind == ScenarioKind::QueuedCancellation)
                StartQueuedCancellation(State);
            State->Context->Io.run();
        }
        catch (...)
        {
            ADD_FAILURE() << "executor escaped before cleanup: " << ExceptionText(std::current_exception());
            std::terminate();
        }

        EXPECT_TRUE(State->Finished);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Failure) << ExceptionText(State->Failure);
        EXPECT_FALSE(State->UnexpectedFailure) << ExceptionText(State->UnexpectedFailure);
        EXPECT_FALSE(State->DeadlineCancelException) << ExceptionText(State->DeadlineCancelException);
        EXPECT_FALSE(State->DeadlineWakeException) << ExceptionText(State->DeadlineWakeException);
        EXPECT_NE(State->Worker, State->User);
        ExpectEndpoint("server", State->Server);
        ExpectEndpoint("peer", State->Peer);
        ExpectTrace(*State);
        State->Storage->Collect();
        EXPECT_EQ(State->Storage->Pending(), State->StorageBefore);
        if (Kind == ScenarioKind::QueuedCancellation)
        {
            EXPECT_TRUE(State->QueuedActiveBeforeRun);
            EXPECT_TRUE(State->CancellationSlotInstalled);
            EXPECT_EQ(State->CompletionsBeforeRun, 0U);
            EXPECT_EQ(State->ReadError, boost::system::error_code(Net::error::operation_aborted));
            EXPECT_EQ(State->ReadBytes, 0U);
        }
        else
        {
            EXPECT_TRUE(State->HandshakeComplete);
            EXPECT_TRUE(State->PeerVerified);
            EXPECT_EQ(State->WrittenBytes, State->Payload.size());
            EXPECT_FALSE(State->ReadError);
            EXPECT_EQ(State->ReadBytes, State->Payload.size());
            EXPECT_EQ(State->Buffer, State->Payload);
        }
    }
} // namespace

TEST(TlsFacadeAllocatorLifetime, QueuedReadCancellation)
{
    RunCase(ScenarioKind::QueuedCancellation);
}

TEST(TlsFacadeAllocatorLifetime, SuccessfulReadAfterVerifiedHandshake)
{
    RunCase(ScenarioKind::SuccessfulRead);
}
