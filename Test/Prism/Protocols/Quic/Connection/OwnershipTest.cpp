/**
 * @file OwnershipTest.cpp
 * @brief 外部 QUIC server 的 owner 与 packet 注入契约。
 */

#include <Prism/Protocols/Quic/Native.hpp>
#include <Prism/Protocols/Quic/Native/Stream/Detail/Admission.hpp>
#include <Prism/Protocols/Quic/QuicConnectionLifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <ngtcp2/ngtcp2.h>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Prism/QuicFactory.hpp>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    struct NativeReceiveTestAccess final
    {
        [[nodiscard]] static auto IngressSize(::Prism::Quic::Server& Owner) noexcept -> std::size_t
        {
            return Owner.Connection_ ? Owner.Connection_->ReceiveIngress_.Size() : 0U;
        }

        [[nodiscard]] static auto IngressBytes(::Prism::Quic::Server& Owner) noexcept -> std::size_t
        {
            return Owner.Connection_ ? Owner.Connection_->ReceiveIngress_.Bytes() : 0U;
        }

        [[nodiscard]] static auto PopIngress(::Prism::Quic::Server& Owner,
            ::Prism::Quic::Detail::OwnedIngressPacket& Packet) noexcept -> bool
        {
            return Owner.Connection_ && Owner.Connection_->ReceiveIngress_.Pop(Packet);
        }

        [[nodiscard]] static auto ProducerCount(::Prism::Quic::Server& Owner) noexcept -> std::size_t
        {
            return Owner.Connection_ ? Owner.Connection_->ReceiveProducers_.load(std::memory_order_acquire)
                                     : 0U;
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    /** @brief 记录租约在延迟启动、等待完成和最终析构时的真实 owner 存续。 */
    struct LeaseObservation final
    {
        std::size_t CloseCalls{0};
        std::size_t DrainCalls{0};
        bool Destroyed{false};
    };

    class ObservedLeaseOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        explicit ObservedLeaseOwner(std::shared_ptr<LeaseObservation> Observation)
            : Observation_(std::move(Observation))
        {
        }
        ~ObservedLeaseOwner() override
        {
            Observation_->Destroyed = true;
        }
        auto Start() -> void override
        {
        }
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const boost::asio::ip::udp::endpoint&)
            -> bool override
        {
            return false;
        }
        [[nodiscard]] auto State() const noexcept -> Prism::Contract::QuicConnectionState override
        {
            return {false, Observation_->CloseCalls != 0U};
        }
        [[nodiscard]] auto RequestClose() noexcept -> std::expected<void, Prism::Fault::Failure> override
        {
            ++Observation_->CloseCalls;
            return {};
        }
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++Observation_->DrainCalls;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        std::shared_ptr<LeaseObservation> Observation_;
    };

    class ThrowingProtocolLifecycle final : public Prism::Protocols::QuicConnectionLifecycle
    {
    public:
        explicit ThrowingProtocolLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : Prism::Protocols::QuicConnectionLifecycle(std::move(Input))
        {
            InstalledOptions_ = Options();
            Install(InstalledOptions_);
        }

        [[nodiscard]] auto InstalledOptions() const noexcept -> const Prism::Quic::ServerOptions&
        {
            return InstalledOptions_;
        }
        [[nodiscard]] auto ControlExecutor() -> boost::asio::any_io_executor
        {
            return Executor();
        }
        [[nodiscard]] auto NativeExecutor() -> boost::asio::any_io_executor
        {
            return ProtocolExecutor();
        }

        std::size_t CloseCalls{0};
        std::size_t DrainCalls{0};

    protected:
        auto CloseProtocol() -> void override
        {
            ++CloseCalls;
            throw std::runtime_error("protocol close fixture failure");
        }

        [[nodiscard]] auto DrainProtocol()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++DrainCalls;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        Prism::Quic::ServerOptions InstalledOptions_{};
    };

    struct TerminalBufferedReadObservation final
    {
        std::array<std::byte, 4> FirstBuffer{};
        std::array<std::byte, 1> ThirdBuffer{};
        std::size_t FirstBytes{0};
        std::size_t SecondBytes{0};
        std::size_t ThirdBytes{0};
        std::error_code FirstError{};
        std::error_code SecondError{};
        std::error_code ThirdError{};
        std::expected<void, Prism::Fault::Failure> CloseResult{};
        std::expected<void, Prism::Fault::Failure> DrainResult{};
    };

    struct TerminalBufferedDrainObservation final
    {
        bool LateReadRejected{false};
        bool DrainCompletedWhileReadReserved{false};
        bool DrainCompleted{false};
        std::exception_ptr DrainException{};
        std::expected<void, Prism::Fault::Failure> DrainResult{};
    };

    struct FragmentedBufferedReadObservation final
    {
        std::array<std::byte, 2> FirstBuffer{};
        std::array<std::byte, 3> SecondBuffer{};
        std::array<std::byte, 2> ThirdBuffer{};
        std::array<std::byte, 2> FourthBuffer{};
        std::array<std::byte, 1> FinalBuffer{};
        std::array<std::size_t, 6> Bytes{};
        std::array<std::error_code, 6> Errors{};
        std::size_t QueueSizeAfterFirstRead{0};
        std::size_t FrontSizeAfterFirstRead{0};
        std::size_t CursorAfterFirstRead{0};
        std::size_t QueueSizeAfterSecondRead{0};
        std::size_t FrontSizeAfterSecondRead{0};
        std::size_t CursorAfterSecondRead{0};
        std::size_t QueueSizeAfterThirdRead{0};
        std::size_t FrontSizeAfterThirdRead{0};
        std::size_t CursorAfterThirdRead{0};
        std::expected<void, Prism::Fault::Failure> CloseResult{};
        std::expected<void, Prism::Fault::Failure> DrainResult{};
    };

    auto RunTerminalBufferedRead(std::shared_ptr<Prism::Quic::Detail::NativeStream> Stream,
        TerminalBufferedReadObservation& Observation) -> boost::asio::awaitable<void>
    {
        Observation.FirstBytes = co_await Stream->Read(std::span<std::byte>{}, Observation.FirstError);
        std::array<std::byte, 2> Buffered{};
        Observation.SecondBytes = co_await Stream->Read(Buffered, Observation.SecondError);
        std::copy(Buffered.begin(), Buffered.end(), Observation.FirstBuffer.begin());
        Observation.ThirdBytes = co_await Stream->Read(Observation.ThirdBuffer, Observation.ThirdError);
        Observation.CloseResult = Stream->Close();
        const auto Activity = Stream->Activity();
        Activity->Seal();
        Observation.DrainResult = co_await Activity->Drain();
    }

    auto RunFragmentedBufferedRead(std::shared_ptr<Prism::Quic::Detail::NativeStream> Stream,
        std::shared_ptr<Prism::Quic::Detail::StreamState> State,
        FragmentedBufferedReadObservation& Observation) -> boost::asio::awaitable<void>
    {
        Observation.Bytes[0] = co_await Stream->Read(std::span<std::byte>{}, Observation.Errors[0]);
        Observation.Bytes[1] = co_await Stream->Read(Observation.FirstBuffer, Observation.Errors[1]);
        Observation.QueueSizeAfterFirstRead = State->Received.size();
        Observation.FrontSizeAfterFirstRead = State->Received.front().size();
        Observation.CursorAfterFirstRead = State->ReceivedOffset;

        Observation.Bytes[2] = co_await Stream->Read(Observation.SecondBuffer, Observation.Errors[2]);
        Observation.QueueSizeAfterSecondRead = State->Received.size();
        Observation.FrontSizeAfterSecondRead = State->Received.front().size();
        Observation.CursorAfterSecondRead = State->ReceivedOffset;

        Observation.Bytes[3] = co_await Stream->Read(Observation.ThirdBuffer, Observation.Errors[3]);
        Observation.QueueSizeAfterThirdRead = State->Received.size();
        Observation.FrontSizeAfterThirdRead = State->Received.front().size();
        Observation.CursorAfterThirdRead = State->ReceivedOffset;

        Observation.Bytes[4] = co_await Stream->Read(Observation.FourthBuffer, Observation.Errors[4]);
        Observation.Bytes[5] = co_await Stream->Read(Observation.FinalBuffer, Observation.Errors[5]);
        Observation.CloseResult = Stream->Close();
        const auto Activity = Stream->Activity();
        Activity->Seal();
        Observation.DrainResult = co_await Activity->Drain();
    }

    auto RunTerminalBufferedDrainBarrier(std::shared_ptr<Prism::Quic::Detail::NativeStream> Stream,
        TerminalBufferedDrainObservation& Observation) -> boost::asio::awaitable<void>
    {
        const auto Executor = co_await boost::asio::this_coro::executor;
        const auto Activity =
            std::static_pointer_cast<Prism::Quic::Detail::NativeStreamActivity>(Stream->Activity());
        {
            auto ReadLease = Activity->BeginTerminalObservation(Stream);
            if (!ReadLease)
            {
                throw std::runtime_error("terminal buffered read lease was rejected");
            }
            boost::asio::co_spawn(Executor, Activity->Drain(),
                [&Observation](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                {
                    Observation.DrainException = std::move(Error);
                    Observation.DrainResult = std::move(Result);
                    Observation.DrainCompleted = true;
                });
            co_await boost::asio::post(Executor, boost::asio::use_awaitable);
            Observation.LateReadRejected = !Activity->BeginTerminalObservation(Stream).has_value();
            Observation.DrainCompletedWhileReadReserved = Observation.DrainCompleted;
        }
        while (!Observation.DrainCompleted)
        {
            co_await boost::asio::post(Executor, boost::asio::use_awaitable);
        }
    }

    auto RunReadAfterTerminalClose(std::shared_ptr<Prism::Quic::Detail::NativeStream> Stream,
        TerminalBufferedReadObservation& Observation) -> boost::asio::awaitable<void>
    {
        Observation.FirstBytes = co_await Stream->Read(Observation.FirstBuffer, Observation.FirstError);
        const auto Activity = Stream->Activity();
        Observation.DrainResult = co_await Activity->Drain();
    }

} // namespace

TEST(QuicOwnership, LeaseDrainPinsOwnerBeforeFirstScheduling)
{
    boost::asio::io_context Io;
    const auto Observation = std::make_shared<LeaseObservation>();
    auto Owner = std::make_shared<ObservedLeaseOwner>(Observation);
    const std::weak_ptr<ObservedLeaseOwner> Weak = Owner;
    auto Lease = std::make_unique<Prism::Contract::QuicConnectionLease>(Owner);
    auto Work = Lease->Drain();
    Owner.reset();
    Lease.reset();
    ASSERT_FALSE(Weak.expired());
    EXPECT_FALSE(Observation->Destroyed);
    EXPECT_EQ(Observation->CloseCalls, 1U);
    EXPECT_EQ(Observation->DrainCalls, 0U);
    bool Completed = false;
    std::exception_ptr Failure;
    boost::asio::co_spawn(Io, std::move(Work),
        [&Completed, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Completed = Result.has_value();
        });
    Io.run();
    EXPECT_FALSE(Failure);
    EXPECT_TRUE(Completed);
    EXPECT_EQ(Observation->DrainCalls, 1U);
    EXPECT_TRUE(Observation->Destroyed);
    EXPECT_TRUE(Weak.expired());
}

TEST(QuicOwnership, NativeDrainPinsFacadeBeforeFirstScheduling)
{
    boost::asio::io_context Io;
    Prism::Quic::ServerOptions Options;
    Options.Executor = Io.get_executor();
    Options.ExternalReceive = true;
    auto Owner = std::make_shared<Prism::Quic::Server>(std::move(Options));
    const std::weak_ptr<Prism::Quic::Server> Weak = Owner;
    auto Work = Owner->Drain();
    Owner.reset();
    ASSERT_FALSE(Weak.expired());
    bool Completed = false;
    std::exception_ptr Failure;
    boost::asio::co_spawn(Io, std::move(Work),
        [&Completed, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Completed = Result.has_value();
        });
    Io.run();
    EXPECT_FALSE(Failure);
    EXPECT_TRUE(Completed);
    EXPECT_TRUE(Weak.expired());
}

TEST(QuicOwnership, ClientDrainPinsConnectionBeforeFirstScheduling)
{
    boost::asio::io_context Io;
    Prism::Quic::ClientOptions Options;
    Options.Executor = Io.get_executor();
    std::optional<Prism::Quic::Client> Owner;
    Owner.emplace(Options);
    auto Work = Owner->Drain();
    Owner.reset();
    Owner.emplace(Options);

    std::exception_ptr Failure;
    auto RunDrain = [&]() -> boost::asio::awaitable<void>
    {
        const auto Result = co_await std::move(Work);
        EXPECT_TRUE(Result);
        EXPECT_FALSE(Owner->Health().Closed);
        Owner->Close();
        const auto Cleanup = co_await Owner->Drain();
        EXPECT_TRUE(Cleanup);
    };
    boost::asio::co_spawn(Io, RunDrain(),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Failure);
}

TEST(QuicOwnership, GatewayDrainPinsConnectionBeforeFirstScheduling)
{
    boost::asio::io_context Io;
    Prism::Quic::ServerOptions Options;
    Options.Executor = Io.get_executor();
    Options.ExternalReceive = true;
    std::optional<Prism::Quic::Gateway> Owner;
    Owner.emplace(std::move(Options));
    auto Server = Owner->Connection();
    const std::weak_ptr<Prism::Quic::Server> WeakServer = Server;
    auto Work = Owner->Drain();
    Server.reset();
    Owner.reset();
    ASSERT_FALSE(WeakServer.expired());

    bool Completed = false;
    std::exception_ptr Failure;
    boost::asio::co_spawn(Io, std::move(Work),
        [&Completed, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Completed = Result.has_value();
        });
    Io.run();
    EXPECT_FALSE(Failure);
    EXPECT_TRUE(Completed);
    EXPECT_TRUE(WeakServer.expired());
}

TEST(QuicOwnership, NgTcp2ErrorsCompareAcrossAdmissionAndShutdown)
{
    const auto Admission = Prism::Quic::Detail::NgTcp2Failure(NGTCP2_ERR_NOBUF);
    const auto Shutdown = Prism::Quic::Detail::NgTcp2IoFailure(NGTCP2_ERR_NOBUF);

    EXPECT_EQ(Admission.Code, Prism::Fault::Code::ResourceUnavailable);
    EXPECT_EQ(Shutdown.Code, Prism::Fault::Code::IoError);
    ASSERT_TRUE(Admission.Native);
    ASSERT_TRUE(Shutdown.Native);
    EXPECT_EQ(Admission.Native, Shutdown.Native);
    const auto StreamBlocked = Prism::Quic::Detail::NgTcp2Failure(NGTCP2_ERR_STREAM_ID_BLOCKED);
    EXPECT_EQ(StreamBlocked.Code, Prism::Fault::Code::WouldBlock);
    EXPECT_EQ(StreamBlocked.Native.category(), Shutdown.Native.category());
}

TEST(QuicOwnership, NativeTerminalReadDrainsBufferedBytesBeforeFin)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 4);
    State->Received.push_back({std::byte{0x41}, std::byte{0x42}});
    State->PeerFin = true;
    State->Closed = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    TerminalBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunTerminalBufferedRead(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Exception);
    EXPECT_EQ(Observation.FirstBytes, 0U);
    EXPECT_FALSE(Observation.FirstError);
    EXPECT_EQ(Observation.SecondBytes, 2U);
    EXPECT_EQ(Observation.FirstBuffer[0], std::byte{0x41});
    EXPECT_EQ(Observation.FirstBuffer[1], std::byte{0x42});
    EXPECT_FALSE(Observation.SecondError);
    EXPECT_EQ(Observation.ThirdBytes, 0U);
    EXPECT_EQ(Observation.ThirdError,
        static_cast<std::error_code>(boost::asio::error::make_error_code(boost::asio::error::eof)));
    EXPECT_TRUE(Observation.CloseResult.has_value());
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, NativeReadCombinesQueuedPacketsAndPreservesRemainder)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 4);
    State->Received.push_back({std::byte{0x41}});
    State->Received.push_back({std::byte{0x42}});
    State->Received.push_back({std::byte{0x43}});
    State->PeerFin = true;
    State->Closed = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);
    TerminalBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunTerminalBufferedRead(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_EQ(Observation.SecondBytes, 2U);
    EXPECT_FALSE(Observation.SecondError);
    EXPECT_EQ(Observation.FirstBuffer[0], std::byte{0x41});
    EXPECT_EQ(Observation.FirstBuffer[1], std::byte{0x42});
    EXPECT_EQ(Observation.ThirdBytes, 1U);
    EXPECT_FALSE(Observation.ThirdError);
    EXPECT_EQ(Observation.ThirdBuffer[0], std::byte{0x43});
    EXPECT_TRUE(State->Received.empty());
    EXPECT_TRUE(Observation.CloseResult.has_value());
    EXPECT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, NativeReceiveCoalescesPacketsAndStartsNewBatchAtBoundary)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 4);
    const std::array<std::byte, 1024> FirstPacket = []
    {
        std::array<std::byte, 1024> Packet{};
        Packet.fill(std::byte{0x11});
        return Packet;
    }();
    const std::array<std::byte, 1024> SecondPacket = []
    {
        std::array<std::byte, 1024> Packet{};
        Packet.fill(std::byte{0x22});
        return Packet;
    }();
    const std::vector<std::byte> BoundaryRemainder(62U * 1024U, std::byte{0x33});
    const std::array<std::byte, 1> NextBatch{std::byte{0x44}};

    Prism::Quic::Detail::AppendStreamReceiveData(*State, std::span<const std::byte>{});
    EXPECT_TRUE(State->Received.empty());
    Prism::Quic::Detail::AppendStreamReceiveData(*State, FirstPacket);
    Prism::Quic::Detail::AppendStreamReceiveData(*State, SecondPacket);
    Prism::Quic::Detail::AppendStreamReceiveData(*State, BoundaryRemainder);

    ASSERT_EQ(State->Received.size(), 1U);
    EXPECT_EQ(State->Received.front().size(), 64U * 1024U);

    Prism::Quic::Detail::AppendStreamReceiveData(*State, NextBatch);

    ASSERT_EQ(State->Received.size(), 2U);
    EXPECT_EQ(State->Received.back().size(), 1U);
    EXPECT_EQ(State->Received.back().front(), std::byte{0x44});

    auto OversizedState = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 6);
    const std::vector<std::byte> OversizedPacket(64U * 1024U + 1U, std::byte{0x55});
    Prism::Quic::Detail::AppendStreamReceiveData(*OversizedState, OversizedPacket);
    Prism::Quic::Detail::AppendStreamReceiveData(*OversizedState, NextBatch);
    ASSERT_EQ(OversizedState->Received.size(), 2U);
    EXPECT_EQ(OversizedState->Received.front().size(), OversizedPacket.size());
    EXPECT_EQ(OversizedState->Received.back().size(), NextBatch.size());
}

TEST(QuicOwnership, NativeReceiveCoalescingPreservesReadOrderAndFin)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 4);
    const std::array FirstPacket{std::byte{0x41}};
    const std::array SecondPacket{std::byte{0x42}};
    const std::array ThirdPacket{std::byte{0x43}};
    Prism::Quic::Detail::AppendStreamReceiveData(*State, FirstPacket);
    Prism::Quic::Detail::AppendStreamReceiveData(*State, SecondPacket);
    Prism::Quic::Detail::AppendStreamReceiveData(*State, ThirdPacket);
    ASSERT_EQ(State->Received.size(), 1U);
    EXPECT_EQ(State->Received.front().size(), 3U);
    State->PeerFin = true;
    State->Closed = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    TerminalBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunTerminalBufferedRead(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Exception);
    EXPECT_EQ(Observation.SecondBytes, 2U);
    EXPECT_EQ(Observation.FirstBuffer[0], std::byte{0x41});
    EXPECT_EQ(Observation.FirstBuffer[1], std::byte{0x42});
    EXPECT_FALSE(Observation.SecondError);
    EXPECT_EQ(Observation.ThirdBytes, 1U);
    EXPECT_EQ(Observation.ThirdBuffer[0], std::byte{0x43});
    EXPECT_FALSE(Observation.ThirdError);
    EXPECT_TRUE(State->Received.empty());
    EXPECT_TRUE(Observation.CloseResult.has_value());
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, NativeReadAdvancesFrontCursorAcrossQueuedPackets)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 6);
    State->Received.push_back({std::byte{0x10}, std::byte{0x11}, std::byte{0x12}, std::byte{0x13}});
    State->Received.push_back({std::byte{0x20}, std::byte{0x21}, std::byte{0x22}});
    State->Received.push_back({std::byte{0x30}});
    State->PeerFin = true;
    State->Closed = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    FragmentedBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunFragmentedBufferedRead(Stream, State, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Exception);
    EXPECT_EQ(Observation.Bytes[0], 0U);
    EXPECT_FALSE(Observation.Errors[0]);
    EXPECT_EQ(Observation.Bytes[1], 2U);
    EXPECT_FALSE(Observation.Errors[1]);
    EXPECT_EQ(Observation.FirstBuffer[0], std::byte{0x10});
    EXPECT_EQ(Observation.FirstBuffer[1], std::byte{0x11});
    EXPECT_EQ(Observation.QueueSizeAfterFirstRead, 3U);
    EXPECT_EQ(Observation.FrontSizeAfterFirstRead, 4U);
    EXPECT_EQ(Observation.CursorAfterFirstRead, 2U);
    EXPECT_EQ(Observation.Bytes[2], 3U);
    EXPECT_FALSE(Observation.Errors[2]);
    EXPECT_EQ(Observation.SecondBuffer[0], std::byte{0x12});
    EXPECT_EQ(Observation.SecondBuffer[1], std::byte{0x13});
    EXPECT_EQ(Observation.SecondBuffer[2], std::byte{0x20});
    EXPECT_EQ(Observation.QueueSizeAfterSecondRead, 2U);
    EXPECT_EQ(Observation.FrontSizeAfterSecondRead, 3U);
    EXPECT_EQ(Observation.CursorAfterSecondRead, 1U);
    EXPECT_EQ(Observation.Bytes[3], 2U);
    EXPECT_FALSE(Observation.Errors[3]);
    EXPECT_EQ(Observation.ThirdBuffer[0], std::byte{0x21});
    EXPECT_EQ(Observation.ThirdBuffer[1], std::byte{0x22});
    EXPECT_EQ(Observation.QueueSizeAfterThirdRead, 1U);
    EXPECT_EQ(Observation.FrontSizeAfterThirdRead, 1U);
    EXPECT_EQ(Observation.CursorAfterThirdRead, 0U);
    EXPECT_EQ(Observation.Bytes[4], 1U);
    EXPECT_FALSE(Observation.Errors[4]);
    EXPECT_EQ(Observation.FourthBuffer[0], std::byte{0x30});
    EXPECT_EQ(Observation.Bytes[5], 0U);
    EXPECT_EQ(Observation.Errors[5],
        static_cast<std::error_code>(boost::asio::error::make_error_code(boost::asio::error::eof)));
    EXPECT_TRUE(State->Received.empty());
    EXPECT_EQ(State->ReceivedOffset, 0U);
    EXPECT_TRUE(Observation.CloseResult.has_value());
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, NativeTerminalReadDrainsBufferedBytesBeforeReset)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 8);
    State->Received.push_back({std::byte{0x51}, std::byte{0x52}});
    State->PeerReset = true;
    State->PeerReadFailure = std::make_error_code(std::errc::connection_reset);
    State->Closed = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    TerminalBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunTerminalBufferedRead(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Exception);
    EXPECT_EQ(Observation.FirstBytes, 0U);
    EXPECT_FALSE(Observation.FirstError);
    EXPECT_EQ(Observation.SecondBytes, 2U);
    EXPECT_EQ(Observation.FirstBuffer[0], std::byte{0x51});
    EXPECT_EQ(Observation.FirstBuffer[1], std::byte{0x52});
    EXPECT_FALSE(Observation.SecondError);
    EXPECT_EQ(Observation.ThirdBytes, 0U);
    EXPECT_EQ(Observation.ThirdError, std::make_error_code(std::errc::connection_reset));
    EXPECT_TRUE(Observation.CloseResult.has_value());
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, TerminalBufferedReadLeaseBlocksDrainAndDrainRejectsNewReads)
{
    boost::asio::io_context Io;
    const auto Executor = boost::asio::make_strand(Io);
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Executor, 12);
    State->Closed = true;
    State->PeerFin = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    TerminalBufferedDrainObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Executor, RunTerminalBufferedDrainBarrier(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Exception);
    EXPECT_TRUE(Observation.LateReadRejected);
    EXPECT_FALSE(Observation.DrainCompletedWhileReadReserved);
    EXPECT_TRUE(Observation.DrainCompleted);
    EXPECT_FALSE(Observation.DrainException);
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, TerminalCloseRejectsNewBufferedReads)
{
    boost::asio::io_context Io;
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Io.get_executor(), 16);
    State->Received.push_back({std::byte{0x61}, std::byte{0x62}});
    State->Closed = true;
    State->PeerFin = true;
    State->NativeTerminal.store(true, std::memory_order_release);
    auto Stream = std::make_shared<Prism::Quic::Detail::NativeStream>(
        std::weak_ptr<Prism::Quic::Detail::NativeConnection>{}, State);

    const auto CloseResult = Stream->Close();
    TerminalBufferedReadObservation Observation;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, RunReadAfterTerminalClose(Stream, Observation),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    EXPECT_TRUE(CloseResult.has_value());
    EXPECT_FALSE(Exception);
    ASSERT_EQ(Observation.FirstBytes, 0U);
    EXPECT_EQ(Observation.FirstError,
        Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled}));
    ASSERT_FALSE(State->Received.empty());
    EXPECT_EQ(State->Received.front().size(), 2U);
    ASSERT_TRUE(Observation.DrainResult.has_value());
    EXPECT_TRUE(Stream->Activity()->IsRetired());
}

TEST(QuicOwnership, ExternalReceiveServersExposeIndependentInjectionState)
{
    using Server = Prism::Quic::Server;
    using Udp = boost::asio::ip::udp;

    boost::asio::io_context Io;
    auto Socket =
        std::make_shared<Udp::socket>(Io, Udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    const auto FirstPeer = Udp::endpoint(boost::asio::ip::address_v4::loopback(), 4433);
    const auto SecondPeer = Udp::endpoint(boost::asio::ip::address_v4::loopback(), 4434);
    const std::array FirstPayload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
    const std::array SecondPayload{std::byte{0x44}, std::byte{0x55}};

    Prism::Quic::ServerOptions FirstOptions;
    FirstOptions.Executor = Io.get_executor();
    FirstOptions.ProtocolExecutor = Io.get_executor();
    FirstOptions.Socket = Socket;
    FirstOptions.LocalEndpoint = Socket->local_endpoint();
    FirstOptions.Sender = Prism::Testing::Quic::MakeSender(Socket);
    FirstOptions.ExternalReceive = true;
    FirstOptions.ExpectedAlpn = "h3";
    Prism::Quic::ServerOptions SecondOptions = FirstOptions;

    auto First = std::make_shared<Server>(std::move(FirstOptions));
    auto Second = std::make_shared<Server>(std::move(SecondOptions));

    ASSERT_TRUE(First->ReceivePacket(FirstPayload, FirstPeer));
    ASSERT_TRUE(Second->ReceivePacket(SecondPayload, SecondPeer));
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*First), 1U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*First), FirstPayload.size());
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Second), 1U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Second), SecondPayload.size());

    Prism::Quic::Detail::OwnedIngressPacket FirstIngress;
    Prism::Quic::Detail::OwnedIngressPacket SecondIngress;
    ASSERT_TRUE(Prism::Quic::Detail::NativeReceiveTestAccess::PopIngress(*First, FirstIngress));
    ASSERT_TRUE(Prism::Quic::Detail::NativeReceiveTestAccess::PopIngress(*Second, SecondIngress));
    EXPECT_EQ(FirstIngress.Peer, FirstPeer);
    EXPECT_EQ(FirstIngress.Payload, (std::vector<std::byte>{FirstPayload.begin(), FirstPayload.end()}));
    EXPECT_EQ(SecondIngress.Peer, SecondPeer);
    EXPECT_EQ(SecondIngress.Payload, (std::vector<std::byte>{SecondPayload.begin(), SecondPayload.end()}));
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*First), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*First), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Second), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Second), 0U);
}

TEST(QuicOwnership, ServerCallbacksAreInstanceOwnedAndCloseOnce)
{
    using Server = Prism::Quic::Server;
    using Udp = boost::asio::ip::udp;

    boost::asio::io_context Io;
    auto Socket = std::make_shared<Udp::socket>(Io);
    int FirstClosed = 0;
    int SecondClosed = 0;
    int FirstStreams = 0;
    int SecondStreams = 0;
    int FirstDatagrams = 0;
    int SecondDatagrams = 0;

    Prism::Quic::ServerOptions FirstOptions;
    FirstOptions.Executor = Io.get_executor();
    FirstOptions.Socket = Socket;
    FirstOptions.Sender = Prism::Testing::Quic::MakeSender(Socket);
    FirstOptions.ExternalReceive = true;
    FirstOptions.OnEstablished = [](std::string Alpn)
    {
        EXPECT_TRUE(Alpn.empty());
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnStream = [&FirstStreams](Prism::Quic::SharedStreamProvider)
    {
        ++FirstStreams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnDatagram = [&FirstDatagrams](Prism::Quic::SharedDatagramProvider)
    {
        ++FirstDatagrams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnClosed = [&FirstClosed] { ++FirstClosed; };

    Prism::Quic::ServerOptions SecondOptions;
    SecondOptions.Executor = Io.get_executor();
    SecondOptions.Socket = Socket;
    SecondOptions.Sender = Prism::Testing::Quic::MakeSender(Socket);
    SecondOptions.ExternalReceive = true;
    SecondOptions.ExpectedAlpn = "h3";
    SecondOptions.OnEstablished = [](std::string Alpn)
    {
        EXPECT_TRUE(Alpn.empty());
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnStream = [&SecondStreams](Prism::Quic::SharedStreamProvider)
    {
        ++SecondStreams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnDatagram = [&SecondDatagrams](Prism::Quic::SharedDatagramProvider)
    {
        ++SecondDatagrams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnClosed = [&SecondClosed] { ++SecondClosed; };

    auto First = std::make_shared<Server>(std::move(FirstOptions));
    auto Second = std::make_shared<Server>(std::move(SecondOptions));
    First->Start();
    Second->Start();
    First->Close();
    Second->Close();
    Io.run();

    EXPECT_EQ(FirstClosed, 1);
    EXPECT_EQ(SecondClosed, 1);
    EXPECT_EQ(FirstStreams, 0);
    EXPECT_EQ(SecondStreams, 0);
    EXPECT_EQ(FirstDatagrams, 0);
    EXPECT_EQ(SecondDatagrams, 0);
}

TEST(QuicOwnership, ServerOptionsExposeTuicAuthenticationHooks)
{
    Prism::Quic::ServerOptions Options;
    Options.OnUnidirectional = [](Prism::Quic::SharedStreamProvider)
    { return std::expected<void, Prism::Fault::Failure>{}; };
    Options.OnExporter = [](Prism::Quic::ServerOptions::KeyingMaterialExporter Exporter)
    {
        EXPECT_TRUE(static_cast<bool>(Exporter));
        return std::expected<void, Prism::Fault::Failure>{};
    };

    EXPECT_TRUE(static_cast<bool>(Options.OnUnidirectional));
    EXPECT_TRUE(static_cast<bool>(Options.OnExporter));
}

TEST(QuicOwnership, ProtocolCloseFailureStillAttemptsProtocolDrain)
{
    boost::asio::io_context Io;
    const auto Control = boost::asio::any_io_executor(boost::asio::make_strand(Io));
    const auto Worker = boost::asio::any_io_executor(boost::asio::make_strand(Io));
    auto Socket = std::make_shared<boost::asio::ip::udp::socket>(Io);
    Socket->open(boost::asio::ip::udp::v4());
    Socket->bind({boost::asio::ip::address_v4::loopback(), 0});
    auto Tls = std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
    auto Sender = Prism::Testing::Quic::MakeSender(Socket);
    auto Owner = std::make_shared<ThrowingProtocolLifecycle>(Prism::Protocols::QuicConnectionPreparation{
        Prism::Contract::QuicListenerResources{Control, Worker, Socket, Tls, Sender},
        Prism::Contract::QuicAcceptRequest{}, {}, {}});
    const auto& NativeOptions = Owner->InstalledOptions();
    EXPECT_EQ(Owner->ControlExecutor(), Control);
    EXPECT_EQ(Owner->NativeExecutor(), Worker);
    EXPECT_EQ(NativeOptions.Executor, Worker);
    EXPECT_EQ(NativeOptions.ProtocolExecutor, Worker);
    EXPECT_EQ(NativeOptions.LocalEndpoint, Socket->local_endpoint());

    const auto CloseRequest = Owner->RequestClose();
    ASSERT_TRUE(CloseRequest);
    Io.run();

    EXPECT_EQ(Owner->CloseCalls, 1U);
    EXPECT_EQ(Owner->DrainCalls, 1U);

    Io.restart();
    Prism::Fault::Failure DrainFailure;
    std::exception_ptr DrainException;
    boost::asio::co_spawn(Io, Owner->Drain(),
        [&DrainFailure, &DrainException](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainException = std::move(Error);
            if (!Result)
                DrainFailure = Result.error();
        });
    Io.run();
    EXPECT_FALSE(DrainException);
    EXPECT_EQ(DrainFailure.Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(Owner->CloseCalls, 1U);
    EXPECT_EQ(Owner->DrainCalls, 1U);
}
