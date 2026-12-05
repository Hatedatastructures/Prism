/**
 * @file StreamIso.cpp
 * @brief 验证单流信用耗尽不得阻塞同连接其他流或 datagram。
 */

#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include "LoopHelp.hpp"
#include "DgSendAcc.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    constexpr std::size_t CreditBlockedPayloadBytes = (1U << 20U) + 1U;
    constexpr std::size_t IsolationPayloadBytes = 32U;
    constexpr auto PreconditionTimeout = std::chrono::seconds(5);
    constexpr auto IsolationTimeout = std::chrono::seconds(2);

    /** @brief 保存一次流读写尝试及其完成结果。 */
    struct StreamAttempt final
    {
        StreamAttempt(Net::any_io_executor Executor, Quic::SharedStreamProvider WriterValue,
            const std::size_t PayloadBytes)
            : Started(Executor, 1), Completed(Executor, 1), Writer(std::move(WriterValue)),
              Payload(PayloadBytes, std::byte{0x5A}), Received(PayloadBytes)
        {
        }

        StreamAttempt(Net::any_io_executor Executor, Quic::SharedStreamProvider WriterValue,
            Quic::SharedStreamProvider ReaderValue)
            : StreamAttempt(std::move(Executor), std::move(WriterValue), IsolationPayloadBytes)
        {
            Reader = std::move(ReaderValue);
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_signal Cancellation;
        Quic::SharedStreamProvider Writer;
        Quic::SharedStreamProvider Reader;
        std::vector<std::byte> Payload;
        std::vector<std::byte> Received;
        std::size_t Written{0U};
        std::size_t Read{0U};
        std::error_code WriteError;
        std::error_code ReadError;
        std::exception_ptr Failure;
    };

    /** @brief 保存一次数据报收发尝试及其完成结果。 */
    struct DatagramAttempt final
    {
        explicit DatagramAttempt(Net::any_io_executor Executor, Quic::SharedDatagramProvider ClientValue,
            Quic::SharedDatagramProvider ServerValue)
            : Started(Executor, 1), Completed(Executor, 1), Client(std::move(ClientValue)),
              Server(std::move(ServerValue))
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_signal Cancellation;
        Quic::SharedDatagramProvider Client;
        Quic::SharedDatagramProvider Server;
        std::array<std::byte, IsolationPayloadBytes> Payload{};
        std::array<std::byte, IsolationPayloadBytes> Received{};
        std::size_t Sent{0U};
        std::size_t Read{0U};
        std::error_code SendError;
        std::error_code ReadError;
        std::exception_ptr Failure;
    };

    /** @brief 记录流控额度及出站队列的观察快照。 */
    struct CreditExhaustionState final
    {
        std::uint64_t AStreamCredit{0U};
        std::uint64_t BStreamCredit{0U};
        std::uint64_t ConnectionCredit{0U};
        std::uint64_t CongestionWindow{0U};
        std::size_t OutboundEntries{0U};
        std::size_t FrontLength{0U};
        std::size_t OutboundDataPackets{0U};
        std::size_t OutboundControlPackets{0U};
        std::size_t OpenReservations{0U};
        std::size_t PendingWriteWaiters{0U};
        bool Sending{false};
        bool WritePermitReady{false};
        bool OutboundSpaceAvailable{false};
        bool DatagramSendIdle{false};

        [[nodiscard]] auto IsStreamCreditExhausted() const noexcept
            -> bool
        {
            return AStreamCredit == 0U && BStreamCredit >= IsolationPayloadBytes &&
                ConnectionCredit > IsolationPayloadBytes &&
                CongestionWindow >= Quic::Detail::DgSendAcc::MaxTxPacketBytes() &&
                OutboundControlPackets == 0U && PendingWriteWaiters == 0U && !Sending &&
                OutboundSpaceAvailable && DatagramSendIdle;
        }

        [[nodiscard]] auto HasBaselinePermitReservation() const noexcept
            -> bool
        {
            return AStreamCredit == 0U && OutboundEntries == 1U && FrontLength == 0U &&
                OutboundDataPackets == 1U && OutboundControlPackets == 0U && OpenReservations == 1U &&
                !Sending && !WritePermitReady && OutboundSpaceAvailable && !DatagramSendIdle;
        }
    };

    /** @brief 记录隔离场景的完成、阻塞和超时状态。 */
    struct IsolationObservation final
    {
        std::size_t PendingWriteWaiters{0U};
        bool WritePermitReady{true};
        bool ACompleted{false};
        bool BCompleted{false};
        bool DatagramCompleted{false};
        bool BaselineSharedPermitBlockSeen{false};
        bool TimedOut{false};
        CreditExhaustionState Exhaustion;

        [[nodiscard]] auto HasSharedPermitBlock() const noexcept
            -> bool
        {
            return Exhaustion.HasBaselinePermitReservation() && PendingWriteWaiters == 2U && !ACompleted &&
                !BCompleted && !DatagramCompleted;
        }

        [[nodiscard]] auto HasBothIsolationCompletions() const noexcept
            -> bool
        {
            return BCompleted && DatagramCompleted;
        }
    };

    /** @brief 持有隔离场景的连接、流和数据报操作。 */
    struct Scenario final
    {
        Scenario(Net::any_io_executor Executor, std::shared_ptr<Quic::Client> ClientValue,
            std::shared_ptr<Quic::Server> ServerValue)
            : ExecutorValue(std::move(Executor)), Client(std::move(ClientValue)),
              Server(std::move(ServerValue))
        {
        }

        auto PrepareStop() noexcept
            -> void
        {
            if (StopPrepared)
                return;
            StopPrepared = true;
            // 普通隔离场景关闭服务端流 A，触发 STOP_SENDING；
            // 取消场景在清理前单独发出调用方取消信号。
            {
                Quic::SharedStreamProvider Reader;
                if (A)
                {
                    Reader = A->Reader;
                }
                CloseStream(Reader);
            }
            {
                Quic::SharedStreamProvider Reader;
                if (B)
                {
                    Reader = B->Reader;
                }
                CloseStream(Reader);
            }
            {
                Quic::SharedStreamProvider Writer;
                if (B)
                {
                    Writer = B->Writer;
                }
                CloseStream(Writer);
            }
            {
                Quic::SharedDatagramProvider Client;
                if (Datagram)
                {
                    Client = Datagram->Client;
                }
                CancelDatagram(Client);
            }
            {
                Quic::SharedDatagramProvider Server;
                if (Datagram)
                {
                    Server = Datagram->Server;
                }
                CancelDatagram(Server);
            }
            EmitCancellation(B);
            if (Datagram)
                Datagram->Cancellation.emit(Net::cancellation_type::all);
        }

        auto CloseConnections() noexcept
            -> void
        {
            if (Client)
                Client->Close();
            if (Server)
                Server->Close();
        }

        Net::any_io_executor ExecutorValue;
        std::shared_ptr<Quic::Client> Client;
        std::shared_ptr<Quic::Server> Server;
        std::shared_ptr<Quic::Detail::NativeConn> Connection;
        std::shared_ptr<StreamAttempt> A;
        std::shared_ptr<StreamAttempt> B;
        std::shared_ptr<DatagramAttempt> Datagram;
        bool ObservationTimedOut{false};
        bool StopPrepared{false};

    private:
        static auto CloseStream(const Quic::SharedStreamProvider& Stream) noexcept
            -> void
        {
            if (!Stream)
                return;
            try
            {
                (void)Stream->Close();
            }
            catch (...)
            {
            }
        }

        static auto CancelDatagram(const Quic::SharedDatagramProvider& Provider) noexcept
            -> void
        {
            if (!Provider)
                return;
            try
            {
                Provider->Cancel();
            }
            catch (...)
            {
            }
        }

        static auto EmitCancellation(const std::shared_ptr<StreamAttempt>& Attempt) noexcept
            -> void
        {
            if (Attempt)
                Attempt->Cancellation.emit(Net::cancellation_type::all);
        }
    };

    auto CompleteAttempt(const std::shared_ptr<StreamAttempt>& Attempt, std::exception_ptr Failure)
        -> void
    {
        if (Failure)
            Attempt->Failure = std::move(Failure);
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto CompleteDatagram(const std::shared_ptr<DatagramAttempt>& Attempt, std::exception_ptr Failure)
        -> void
    {
        if (Failure)
            Attempt->Failure = std::move(Failure);
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto RunStreamWrite(const std::shared_ptr<StreamAttempt> Attempt)
        -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            Attempt->Written = co_await Attempt->Writer->Write(Attempt->Payload, Attempt->WriteError);
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto ReadStreamPayload(const std::shared_ptr<StreamAttempt> Attempt)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Offset = 0U;
        while (Offset < Attempt->Received.size())
        {
            const auto Count = co_await Attempt->Reader->Read(
                std::span<std::byte>(Attempt->Received).subspan(Offset), Attempt->ReadError);
            if (Attempt->ReadError || Count == 0U || Count > Attempt->Received.size() - Offset)
                break;
            Offset += Count;
        }
        Attempt->Read = Offset;
        co_return Offset;
    }

    auto RunStreamExchange(const std::shared_ptr<StreamAttempt> Attempt)
        -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            const auto [Written, Read] = co_await (
                Attempt->Writer->Write(Attempt->Payload, Attempt->WriteError) && ReadStreamPayload(Attempt));
            Attempt->Written = Written;
            Attempt->Read = Read;
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto ReadDatagram(const std::shared_ptr<DatagramAttempt> Attempt)
        -> Net::awaitable<std::size_t>
    {
        const auto Count = co_await Attempt->Server->Receive(Attempt->Received, Attempt->ReadError);
        Attempt->Read = Count;
        co_return Count;
    }

    auto RunDatagramExchange(const std::shared_ptr<DatagramAttempt> Attempt)
        -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            const auto [Sent, Read] = co_await (
                Attempt->Client->Send(Attempt->Payload, Attempt->SendError) && ReadDatagram(Attempt));
            Attempt->Sent = Sent;
            Attempt->Read = Read;
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto SpawnAttempt(Scenario& Owner, const std::shared_ptr<StreamAttempt>& Attempt, auto Operation)
        -> void
    {
        Net::co_spawn(Owner.ExecutorValue, Operation(Attempt),
            Net::bind_cancellation_slot(Attempt->Cancellation.slot(),
                [Attempt](const std::exception_ptr Failure) { CompleteAttempt(Attempt, Failure); }));
    }

    auto SpawnDatagram(Scenario& Owner)
        -> void
    {
        Net::co_spawn(Owner.ExecutorValue, RunDatagramExchange(Owner.Datagram),
            Net::bind_cancellation_slot(Owner.Datagram->Cancellation.slot(),
                [Attempt = Owner.Datagram](const std::exception_ptr Failure)
                { CompleteDatagram(Attempt, Failure); }));
    }

    auto ObserveCreditExhaustion(const Scenario& Owner)
        -> CreditExhaustionState
    {
        CreditExhaustionState State;
        if (!Owner.Connection || !Owner.A || !Owner.A->Writer || !Owner.B || !Owner.B->Writer)
            return State;
        const auto& Connection = *Owner.Connection;
        State.AStreamCredit = Quic::Detail::DgSendAcc::StreamCreditRemaining(Connection,
            Owner.A->Writer->StreamId());
        State.BStreamCredit = Quic::Detail::DgSendAcc::StreamCreditRemaining(Connection,
            Owner.B->Writer->StreamId());
        State.ConnectionCredit =
            Quic::Detail::DgSendAcc::ConnectionCreditRemaining(Connection);
        State.CongestionWindow =
            Quic::Detail::DgSendAcc::CongestionWindowRemaining(Connection);
        State.OutboundEntries = Quic::Detail::DgSendAcc::OutboundQueueEntries(Connection);
        State.FrontLength = Quic::Detail::DgSendAcc::FrontOutboundPacketLength(Connection);
        State.OutboundDataPackets =
            Quic::Detail::DgSendAcc::OutboundDataPackets(Connection);
        State.OutboundControlPackets =
            Quic::Detail::DgSendAcc::OutboundControlPackets(Connection);
        State.OpenReservations =
            Quic::Detail::DgSendAcc::OpenOutboundReservations(Connection);
        State.PendingWriteWaiters =
            Quic::Detail::DgSendAcc::PendingWriteWaiters(Connection);
        State.Sending = Quic::Detail::DgSendAcc::IsOutboundSendActive(Connection);
        State.WritePermitReady = Quic::Detail::DgSendAcc::IsWritePermitReady(Connection);
        State.OutboundSpaceAvailable =
            Quic::Detail::DgSendAcc::HasOutboundDataSpace(Connection);
        State.DatagramSendIdle =
            !Quic::Detail::DgSendAcc::HasActiveDatagramSend(Connection);
        return State;
    }

    auto WaitForCreditExhaustion(Scenario& Owner)
        -> Net::awaitable<CreditExhaustionState>
    {
        const auto Deadline = std::chrono::steady_clock::now() + PreconditionTimeout;
        Net::steady_timer Poll(Owner.ExecutorValue);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            const auto State = ObserveCreditExhaustion(Owner);
            if (State.IsStreamCreditExhausted() || Owner.A->Completed.ready())
                co_return State;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code TimerError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
        }
        co_return ObserveCreditExhaustion(Owner);
    }

    auto ObserveIsolation(const Scenario& Owner)
        -> IsolationObservation
    {
        IsolationObservation State;
        if (Owner.Connection)
        {
            State.Exhaustion = ObserveCreditExhaustion(Owner);
            State.PendingWriteWaiters =
                Quic::Detail::DgSendAcc::PendingWriteWaiters(*Owner.Connection);
            State.WritePermitReady =
                Quic::Detail::DgSendAcc::IsWritePermitReady(*Owner.Connection);
        }
        State.ACompleted = Owner.A && Owner.A->Completed.ready();
        State.BCompleted = Owner.B && Owner.B->Completed.ready();
        State.DatagramCompleted = Owner.Datagram && Owner.Datagram->Completed.ready();
        return State;
    }

    auto WaitForIsolation(Scenario& Owner, Net::steady_timer& LivenessTimer)
        -> Net::awaitable<IsolationObservation>
    {
        const auto Deadline = std::chrono::steady_clock::now() + IsolationTimeout;
        Net::steady_timer Poll(Owner.ExecutorValue);
        IsolationObservation State;
        bool BaselineSharedPermitBlockSeen = false;
        while (std::chrono::steady_clock::now() < Deadline)
        {
            State = ObserveIsolation(Owner);
            BaselineSharedPermitBlockSeen = BaselineSharedPermitBlockSeen || State.HasSharedPermitBlock();
            State.BaselineSharedPermitBlockSeen = BaselineSharedPermitBlockSeen;
            if (Owner.ObservationTimedOut)
            {
                State.TimedOut = true;
                co_return State;
            }
            if (State.HasBothIsolationCompletions())
                co_return State;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        State = ObserveIsolation(Owner);
        BaselineSharedPermitBlockSeen = BaselineSharedPermitBlockSeen || State.HasSharedPermitBlock();
        State.BaselineSharedPermitBlockSeen = BaselineSharedPermitBlockSeen;
        if (Owner.ObservationTimedOut || !State.HasBothIsolationCompletions())
        {
            State.TimedOut = true;
            (void)LivenessTimer.cancel();
        }
        co_return State;
    }

    auto StartLivenessTimer(const std::shared_ptr<Scenario>& Owner, Net::steady_timer& Timer)
        -> void
    {
        Timer.expires_after(IsolationTimeout);
        Timer.async_wait(
            [Owner](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                Owner->ObservationTimedOut = true;
            });
    }

    auto CloseAndDrain(Scenario& Owner)
        -> Net::awaitable<void>
    {
        Owner.CloseConnections();
        const auto [ClientDrained, ServerDrained] = co_await (Owner.Client->Drain() && Owner.Server->Drain());
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Owner.Client->IsRetired());
        EXPECT_TRUE(Owner.Server->IsRetired());
    }

    auto StopAndDrain(std::shared_ptr<Scenario> Owner, const bool AwaitBlockedA)
        -> Net::awaitable<void>
    {
        Owner->PrepareStop();
        Owner->CloseConnections();
        if (AwaitBlockedA && Owner->A)
            (void)co_await Owner->A->Completed.async_receive(Net::use_awaitable);
        co_await CloseAndDrain(*Owner);
    }

    auto FailAndStop(std::shared_ptr<Scenario> Owner, const bool AwaitBlockedA, const char* Message)
        -> Net::awaitable<void>
    {
        ADD_FAILURE() << Message;
        co_await StopAndDrain(std::move(Owner), AwaitBlockedA);
    }

    auto VerifyIsolationAndDrain(std::shared_ptr<Scenario> Owner, const IsolationObservation Isolation)
        -> Net::awaitable<void>
    {
        const bool BCompletedBeforeCleanup = Isolation.BCompleted;
        const bool DatagramCompletedBeforeCleanup = Isolation.DatagramCompleted;
        const bool ABlockedBeforeCleanup = !Isolation.ACompleted;
        const bool BaselineSharedPermitBlockSeen = Isolation.BaselineSharedPermitBlockSeen;

        Owner->PrepareStop();
        (void)co_await Owner->A->Completed.async_receive(Net::use_awaitable);
        (void)co_await Owner->B->Completed.async_receive(Net::use_awaitable);
        (void)co_await Owner->Datagram->Completed.async_receive(Net::use_awaitable);

        const bool ConnectionStayedOpen = !Owner->Client->Health().Closed && !Owner->Server->Health().Closed;
        EXPECT_FALSE(Isolation.TimedOut);
        EXPECT_TRUE(BCompletedBeforeCleanup)
            << "baseline_shared_permit_block=" << BaselineSharedPermitBlockSeen
            << " waiters=" << Isolation.PendingWriteWaiters << " permit_ready=" << Isolation.WritePermitReady;
        EXPECT_TRUE(DatagramCompletedBeforeCleanup)
            << "baseline_shared_permit_block=" << BaselineSharedPermitBlockSeen
            << " waiters=" << Isolation.PendingWriteWaiters << " permit_ready=" << Isolation.WritePermitReady;
        EXPECT_TRUE(ABlockedBeforeCleanup);
        EXPECT_FALSE(Owner->A->Failure);
        EXPECT_GT(Owner->A->Written, 0U);
        EXPECT_LT(Owner->A->Written, Owner->A->Payload.size());
        EXPECT_EQ(Owner->A->WriteError, std::make_error_code(std::errc::broken_pipe));
        EXPECT_FALSE(Owner->B->Failure);
        EXPECT_FALSE(Owner->Datagram->Failure);
        EXPECT_FALSE(Owner->B->WriteError);
        EXPECT_FALSE(Owner->B->ReadError);
        EXPECT_EQ(Owner->B->Written, Owner->B->Payload.size());
        EXPECT_EQ(Owner->B->Read, Owner->B->Received.size());
        EXPECT_EQ(Owner->B->Received, Owner->B->Payload);
        EXPECT_FALSE(Owner->Datagram->SendError);
        EXPECT_FALSE(Owner->Datagram->ReadError);
        EXPECT_EQ(Owner->Datagram->Sent, Owner->Datagram->Payload.size());
        EXPECT_EQ(Owner->Datagram->Read, Owner->Datagram->Received.size());
        EXPECT_EQ(Owner->Datagram->Received, Owner->Datagram->Payload);
        EXPECT_TRUE(ConnectionStayedOpen);
        const auto& Connection = *Owner->Connection;
        EXPECT_EQ(Quic::Detail::DgSendAcc::PendingWriteWaiters(Connection), 0U);
        EXPECT_FALSE(Quic::Detail::DgSendAcc::HasOpenOutboundReservation(Connection));
        EXPECT_TRUE(Quic::Detail::DgSendAcc::IsWritePermitReady(Connection));

        co_await CloseAndDrain(*Owner);
    }

    auto RunCancelledCreditWait(std::shared_ptr<Scenario> Owner)
        -> Net::awaitable<void>
    {
        Owner->Server->Start();
        Owner->Client->Start();
        const auto Handshake = co_await (Owner->Server->WaitHandshake() && Owner->Client->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await FailAndStop(Owner, false, "native QUIC handshake failed");
            co_return;
        }

        auto OpenedA = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        auto OpenedB = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        EXPECT_TRUE(OpenedA);
        EXPECT_TRUE(OpenedB);
        if (!OpenedA || !OpenedB)
        {
            co_await FailAndStop(Owner, false, "failed to open stream A or B");
            co_return;
        }
        auto [ClientA, ServerA] = std::move(*OpenedA);
        auto [ClientB, ServerB] = std::move(*OpenedB);
        auto ClientDatagram = Owner->Client->Datagram();
        auto NativeDatagram = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        EXPECT_TRUE(NativeDatagram);
        if (!NativeDatagram)
        {
            co_await FailAndStop(Owner, false, "native datagram provider unavailable");
            co_return;
        }

        Owner->Connection = Quic::Detail::DgSendAcc::Owner(*NativeDatagram);
        Owner->A = std::make_shared<StreamAttempt>(Owner->ExecutorValue, ClientA, CreditBlockedPayloadBytes);
        Owner->A->Reader = ServerA;
        Owner->B = std::make_shared<StreamAttempt>(Owner->ExecutorValue, ClientB, ServerB);
        EXPECT_TRUE(Owner->Connection);
        if (!Owner->Connection)
        {
            co_await FailAndStop(Owner, false, "native QUIC connection owner unavailable");
            co_return;
        }

        SpawnAttempt(*Owner, Owner->A, RunStreamWrite);
        (void)co_await Owner->A->Started.async_receive(Net::use_awaitable);
        const auto Exhaustion = co_await WaitForCreditExhaustion(*Owner);
        EXPECT_TRUE(Exhaustion.IsStreamCreditExhausted());
        if (!Exhaustion.IsStreamCreditExhausted())
        {
            co_await FailAndStop(Owner, true, "required stream-credit blocked state was not reached");
            co_return;
        }

        Owner->A->Cancellation.emit(Net::cancellation_type::all);
        const auto Deadline = std::chrono::steady_clock::now() + IsolationTimeout;
        Net::steady_timer Poll(Owner->ExecutorValue);
        while (!Owner->A->Completed.ready() && std::chrono::steady_clock::now() < Deadline)
        {
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        EXPECT_TRUE(Owner->A->Completed.ready());

        std::error_code CancellationError = Owner->A->WriteError;
        if (Owner->A->Failure)
        {
            try
            {
                std::rethrow_exception(Owner->A->Failure);
            }
            catch (const boost::system::system_error& Error)
            {
                CancellationError = Quic::Detail::ToStdError(Error.code());
            }
            catch (...)
            {
                ADD_FAILURE() << "credit-wait cancellation raised an unexpected exception";
            }
        }
        EXPECT_EQ(CancellationError, Quic::Detail::ToStdError(Prism::Error::Canceled));
        EXPECT_LT(Owner->A->Written, Owner->A->Payload.size());
        if (Owner->A->Completed.ready())
            (void)co_await Owner->A->Completed.async_receive(Net::use_awaitable);
        const auto& Connection = *Owner->Connection;
        EXPECT_EQ(Quic::Detail::DgSendAcc::PendingWriteWaiters(Connection), 0U);
        EXPECT_FALSE(Quic::Detail::DgSendAcc::HasOpenOutboundReservation(Connection));
        EXPECT_TRUE(Quic::Detail::DgSendAcc::IsWritePermitReady(Connection));
        co_await StopAndDrain(std::move(Owner), false);
    }

    auto RunIsolationScenario(std::shared_ptr<Scenario> Owner)
        -> Net::awaitable<void>
    {
        Owner->Server->Start();
        Owner->Client->Start();
        const auto Handshake = co_await (Owner->Server->WaitHandshake() && Owner->Client->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await FailAndStop(Owner, false, "native QUIC handshake failed");
            co_return;
        }

        auto OpenedA = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        EXPECT_TRUE(OpenedA);
        if (!OpenedA)
        {
            co_await FailAndStop(Owner, false, "failed to open stream A");
            co_return;
        }
        auto OpenedB = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        EXPECT_TRUE(OpenedB);
        if (!OpenedB)
        {
            co_await FailAndStop(Owner, false, "failed to open stream B");
            co_return;
        }

        auto [ClientA, ServerA] = std::move(*OpenedA);
        auto [ClientB, ServerB] = std::move(*OpenedB);
        std::array<std::byte, 1> ServerBMarker{};
        std::error_code MarkerError;
        EXPECT_EQ(co_await ServerB->Read(ServerBMarker, MarkerError), ServerBMarker.size());
        EXPECT_FALSE(MarkerError);
        EXPECT_EQ(ServerBMarker[0], std::byte{0x5A});

        auto ClientDatagram = Owner->Client->Datagram();
        auto ServerDatagram = Owner->Server->Datagram();
        EXPECT_TRUE(ClientDatagram);
        EXPECT_TRUE(ServerDatagram);
        auto NativeDatagram = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        EXPECT_TRUE(NativeDatagram);
        if (!ClientDatagram || !ServerDatagram || !NativeDatagram)
        {
            co_await FailAndStop(Owner, false, "native datagram provider unavailable");
            co_return;
        }

        Owner->Connection = Quic::Detail::DgSendAcc::Owner(*NativeDatagram);
        Owner->A = std::make_shared<StreamAttempt>(Owner->ExecutorValue, ClientA, CreditBlockedPayloadBytes);
        Owner->A->Reader = ServerA;
        Owner->B = std::make_shared<StreamAttempt>(Owner->ExecutorValue, ClientB, ServerB);
        Owner->Datagram =
            std::make_shared<DatagramAttempt>(Owner->ExecutorValue, ClientDatagram, ServerDatagram);
        EXPECT_TRUE(Owner->Connection);
        if (!Owner->Connection)
        {
            co_await FailAndStop(Owner, false, "native QUIC connection owner unavailable");
            co_return;
        }

        SpawnAttempt(*Owner, Owner->A, RunStreamWrite);
        (void)co_await Owner->A->Started.async_receive(Net::use_awaitable);
        // 采样稳定的阻塞状态；入站包仍可触发 QueueFlush 和 FlowNotify_，
        // 因此该检查不证明 ACK 或控制帧发送停止。
        const auto Exhaustion = co_await WaitForCreditExhaustion(*Owner);
        EXPECT_TRUE(Exhaustion.IsStreamCreditExhausted())
            << "a_stream=" << Exhaustion.AStreamCredit << " b_stream=" << Exhaustion.BStreamCredit
            << " connection=" << Exhaustion.ConnectionCredit << " cwnd=" << Exhaustion.CongestionWindow
            << " entries=" << Exhaustion.OutboundEntries << " front=" << Exhaustion.FrontLength
            << " data_packets=" << Exhaustion.OutboundDataPackets
            << " control_packets=" << Exhaustion.OutboundControlPackets
            << " reservations=" << Exhaustion.OpenReservations
            << " write_waiters=" << Exhaustion.PendingWriteWaiters << " sending=" << Exhaustion.Sending
            << " permit_ready=" << Exhaustion.WritePermitReady
            << " outbound_space=" << Exhaustion.OutboundSpaceAvailable
            << " datagram_idle=" << Exhaustion.DatagramSendIdle;
        if (!Exhaustion.IsStreamCreditExhausted())
        {
            co_await FailAndStop(Owner, true, "required stream-credit blocked state was not reached");
            co_return;
        }

        // 观察流额度耗尽后的共享许可状态；未插桩确认 ngtcp2 的具体返回值。
        SpawnAttempt(*Owner, Owner->B, RunStreamExchange);
        SpawnDatagram(*Owner);
        (void)co_await Owner->B->Started.async_receive(Net::use_awaitable);
        (void)co_await Owner->Datagram->Started.async_receive(Net::use_awaitable);

        Net::steady_timer LivenessTimer(Owner->ExecutorValue);
        // 定时器用于限制等待时间，不作为延迟阈值。
        StartLivenessTimer(Owner, LivenessTimer);
        // 许可和预约快照用于记录原有阻塞；场景以流 B 和数据报完成为目标。
        const auto Isolation = co_await WaitForIsolation(*Owner, LivenessTimer);
        (void)LivenessTimer.cancel();
        co_await VerifyIsolationAndDrain(Owner, Isolation);
    }

    TEST(NativeQuicLoopback, ExhaustedStreamCreditMustNotBlockPeerStreamOrDatagram)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        auto Owner = std::make_shared<Scenario>(Ioc.get_executor(), Peers.Client, Peers.Server);
        const auto StopPeers = [Owner]()
        {
            Owner->PrepareStop();
            Owner->CloseConnections();
        };
        RunLoopback(Ioc, RunIsolationScenario(Owner),
            LoopbackLifecycle{StopPeers, StopPeers, std::chrono::seconds(15)});
    }

    TEST(NativeQuicLoopback, CancellationCompletesCreditBlockedWrite)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        auto Owner = std::make_shared<Scenario>(Ioc.get_executor(), Peers.Client, Peers.Server);
        const auto StopPeers = [Owner]()
        {
            Owner->PrepareStop();
            Owner->CloseConnections();
        };
        RunLoopback(Ioc, RunCancelledCreditWait(Owner),
            LoopbackLifecycle{StopPeers, StopPeers, std::chrono::seconds(5)});
    }
} // namespace
