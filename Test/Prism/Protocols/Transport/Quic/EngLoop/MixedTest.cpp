/**
 * @file MixedTest.cpp
 * @brief 测量流信用阻塞时同连接 stream 与 datagram 的真实混合负载。
 */
#include <Prism/Protocols/Transport/Quic/Session/Providers.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Reservation.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <numeric>
#include <span>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include "../EngBatch/DgSendAcc.hpp"
#include "LoopHelp.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    using Clock = std::chrono::steady_clock;

    constexpr std::size_t BlockedPayloadBytes = (1U << 20U) + 1U;
    constexpr std::size_t StreamPayloadBytes = 16U * 1024U;
    constexpr std::size_t DatagramPayloadBytes = 64U;
    constexpr std::size_t StreamSampleCount = 128U;
    constexpr std::size_t DatagramSampleCount = 64U;
    constexpr auto PreconditionDeadline = std::chrono::seconds(5);
    constexpr auto WorkloadDeadline = std::chrono::seconds(10);
    constexpr auto LoopbackDeadline = std::chrono::seconds(20);

    /** @brief 保存混合负载的样本、完成情况和超时状态。 */
    struct WorkloadProgress final
    {
        explicit WorkloadProgress(Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1), Cancellation(), Deadline(Executor),
              ExecutorValue(std::move(Executor))
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_signal Cancellation;
        Net::steady_timer Deadline;
        Net::any_io_executor ExecutorValue;
        std::vector<std::int64_t> RoundTripNs;
        Clock::duration Elapsed{};
        std::error_code Error;
        std::exception_ptr Failure;
        std::string FailureText;
        std::size_t CompletedSamples{0U};
        std::size_t Bytes{0U};
        bool DeadlineExpired{false};
        bool Succeeded{false};
    };

    /** @brief 保存流往返负载使用的两端、载荷和启动信号。 */
    struct StreamWorkloadRequest final
    {
        std::shared_ptr<WorkloadProgress> Progress;
        Quic::SharedStreamProvider Client;
        Quic::SharedStreamProvider Server;
        std::shared_ptr<DatagramSignal> StartGate;
        std::vector<std::byte> Payload;
    };

    /** @brief 保存数据报往返负载使用的两端、载荷和启动信号。 */
    struct DatagramWorkloadRequest final
    {
        std::shared_ptr<WorkloadProgress> Progress;
        Quic::SharedDatagramProvider Client;
        Quic::SharedDatagramProvider Server;
        std::shared_ptr<DatagramSignal> StartGate;
        std::vector<std::byte> Payload;
    };

    /** @brief 保存负载完成时预期的名称、字节数和样本数。 */
    struct ExpectedWorkload final
    {
        const char* Name;
        std::size_t Bytes;
        std::size_t Samples;
    };

    /** @brief 保存受流控阻塞的写入及其结果。 */
    struct BlockedWrite final
    {
        explicit BlockedWrite(Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1), Cancellation(),
              Payload(BlockedPayloadBytes, std::byte{0xA5})
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_signal Cancellation;
        Quic::SharedStreamProvider Writer;
        Quic::SharedStreamProvider Reader;
        std::vector<std::byte> Payload;
        std::size_t Written{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    /** @brief 保存流控额度和出站资源的观察快照。 */
    struct BlockedObservation final
    {
        std::uint64_t AStreamCredit{0U};
        std::uint64_t BStreamCredit{0U};
        std::uint64_t ConnectionCredit{0U};
        std::uint64_t CongestionWindow{0U};
        std::size_t OutboundDataPackets{0U};
        std::size_t OutboundControlPackets{0U};
        std::size_t OpenReservations{0U};
        std::size_t PendingWriteWaiters{0U};
        bool Sending{false};
        bool WritePermitReady{false};
        bool ACompleted{false};

        [[nodiscard]] auto IsUsable() const noexcept
            -> bool
        {
            return !ACompleted && AStreamCredit == 0U && BStreamCredit >= StreamPayloadBytes &&
                ConnectionCredit >= StreamPayloadBytes;
        }
    };

    /** @brief 持有混合负载场景的连接、操作和统计状态。 */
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
            {
                Quic::SharedStreamProvider BlockedReader;
                if (BlockedWriter)
                {
                    BlockedReader = BlockedWriter->Reader;
                }
                CloseStream(BlockedReader);
            }
            CloseStream(ClientB);
            CloseStream(ServerB);
            CancelDatagram(ClientDatagram);
            CancelDatagram(ServerDatagram);
            if (BlockedWriter)
                BlockedWriter->Cancellation.emit(Net::cancellation_type::all);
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
        std::shared_ptr<Quic::Detail::QuicSession> Connection;
        std::shared_ptr<BlockedWrite> BlockedWriter;
        Quic::SharedStreamProvider ClientA;
        Quic::SharedStreamProvider ServerA;
        Quic::SharedStreamProvider ClientB;
        Quic::SharedStreamProvider ServerB;
        Quic::SharedDatagramProvider ClientDatagram;
        Quic::SharedDatagramProvider ServerDatagram;
        std::shared_ptr<WorkloadProgress> StreamProgress;
        std::shared_ptr<WorkloadProgress> DatagramProgress;
        BlockedObservation BeforeBlocked;
        BlockedObservation AfterBlocked;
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

        static auto CancelDatagram(const Quic::SharedDatagramProvider& Datagram) noexcept
            -> void
        {
            if (!Datagram)
                return;
            try
            {
                Datagram->Cancel();
            }
            catch (...)
            {
            }
        }
    };

    auto MakePayload(const std::size_t Size, const std::uint8_t Salt)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(Size);
        for (std::size_t Index = 0U; Index < Payload.size(); ++Index)
        {
            const auto Value =
                static_cast<std::uint8_t>((Index * 131U + Salt * 17U + (Index >> 8U) * 7U) & 0xFFU);
            Payload[Index] = static_cast<std::byte>(Value);
        }
        return Payload;
    }

    auto ReadExact(Quic::SharedStreamProvider Stream, std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Offset = 0U;
        while (Offset < Buffer.size())
        {
            const auto Count = co_await Stream->Read(Buffer.subspan(Offset), ErrorCode);
            if (ErrorCode || Count == 0U || Count > Buffer.size() - Offset)
                co_return Offset;
            Offset += Count;
        }
        co_return Offset;
    }

    auto Nanoseconds(const Clock::duration Duration)
        -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(Duration).count();
    }

    auto CompleteBlockedWrite(const std::shared_ptr<BlockedWrite>& Attempt, std::exception_ptr Failure)
        -> void
    {
        if (Failure)
            Attempt->Failure = std::move(Failure);
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto RunBlockedWrite(const std::shared_ptr<BlockedWrite> Attempt)
        -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            Attempt->Written = co_await Attempt->Writer->Write(Attempt->Payload, Attempt->Error);
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
    }

    auto SpawnBlockedWrite(const std::shared_ptr<Scenario>& Owner)
        -> void
    {
        Net::co_spawn(Owner->ExecutorValue, RunBlockedWrite(Owner->BlockedWriter),
            Net::bind_cancellation_slot(Owner->BlockedWriter->Cancellation.slot(),
                [Attempt = Owner->BlockedWriter](const std::exception_ptr Failure)
                { CompleteBlockedWrite(Attempt, Failure); }));
    }

    auto ObserveBlocked(const Scenario& Owner)
        -> BlockedObservation
    {
        BlockedObservation State;
        if (!Owner.Connection || !Owner.ClientA || !Owner.ClientB)
            return State;
        const auto& Connection = *Owner.Connection;
        const auto& Access = Quic::Detail::DgSendAcc{};
        State.AStreamCredit = Access.StreamCreditRemaining(Connection, Owner.ClientA->StreamId());
        State.BStreamCredit = Access.StreamCreditRemaining(Connection, Owner.ClientB->StreamId());
        State.ConnectionCredit = Access.ConnectionCreditRemaining(Connection);
        State.CongestionWindow = Access.CongestionWindowRemaining(Connection);
        State.OutboundDataPackets = Access.OutboundDataPackets(Connection);
        State.OutboundControlPackets = Access.OutboundControlPackets(Connection);
        State.OpenReservations = Access.OpenOutboundReservations(Connection);
        State.PendingWriteWaiters = Access.PendingWriteWaiters(Connection);
        State.Sending = Access.IsOutboundSendActive(Connection);
        State.WritePermitReady = Access.IsWritePermitReady(Connection);
        State.ACompleted = Owner.BlockedWriter && Owner.BlockedWriter->Completed.ready();
        return State;
    }

    auto WaitForBlockedStream(const Scenario& Owner)
        -> Net::awaitable<BlockedObservation>
    {
        Net::steady_timer Poll(Owner.ExecutorValue);
        const auto Deadline = Clock::now() + PreconditionDeadline;
        BlockedObservation State;
        while (Clock::now() < Deadline)
        {
            State = ObserveBlocked(Owner);
            if (State.AStreamCredit == 0U || State.ACompleted)
                co_return State;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return ObserveBlocked(Owner);
    }

    auto PrintBlockedObservation(const char* Phase, const BlockedObservation& State)
        -> void
    {
        std::printf("NATIVE_MIXED_WORKLOAD precondition=%s a_stream_credit=%llu "
                    "b_stream_credit=%llu connection_credit=%llu cwnd=%llu "
                    "outbound_data=%zu outbound_control=%zu reservations=%zu waiters=%zu "
                    "sending=%d permit_ready=%d a_completed=%d a_server_read_calls=0\n",
            Phase, static_cast<unsigned long long>(State.AStreamCredit),
            static_cast<unsigned long long>(State.BStreamCredit),
            static_cast<unsigned long long>(State.ConnectionCredit),
            static_cast<unsigned long long>(State.CongestionWindow), State.OutboundDataPackets,
            State.OutboundControlPackets, State.OpenReservations, State.PendingWriteWaiters,
            BoolFlagCount(State.Sending), BoolFlagCount(State.WritePermitReady),
            BoolFlagCount(State.ACompleted));
    }

    auto RunStreamWorkload(StreamWorkloadRequest Request)
        -> Net::awaitable<void>
    {
        const auto Progress = Request.Progress;
        (void)Progress->Started.try_send(boost::system::error_code{});
        boost::system::error_code GateError;
        co_await Request.StartGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
        if (GateError)
        {
            Progress->Error = GateError;
            Progress->FailureText = "stream start gate failed";
            co_return;
        }

        std::vector<std::byte> ServerPayload(Request.Payload.size());
        std::vector<std::byte> ClientEcho(Request.Payload.size());
        const auto Begin = Clock::now();
        for (std::size_t Sample = 0U; Sample < StreamSampleCount; ++Sample)
        {
            const auto SampleBegin = Clock::now();
            const auto Written = co_await Request.Client->Write(Request.Payload, Progress->Error);
            if (Progress->Error || Written != Request.Payload.size())
            {
                Progress->FailureText = "stream client write did not complete";
                co_return;
            }
            const auto ServerRead = co_await ReadExact(Request.Server, ServerPayload, Progress->Error);
            if (Progress->Error || ServerRead != ServerPayload.size() || ServerPayload != Request.Payload)
            {
                if (!Progress->Error)
                    Progress->Error = std::make_error_code(std::errc::illegal_byte_sequence);
                Progress->FailureText = "stream server receive was incomplete or corrupt";
                co_return;
            }
            const auto Echoed = co_await Request.Server->Write(ServerPayload, Progress->Error);
            if (Progress->Error || Echoed != ServerPayload.size())
            {
                Progress->FailureText = "stream server echo write did not complete";
                co_return;
            }
            const auto ClientRead = co_await ReadExact(Request.Client, ClientEcho, Progress->Error);
            if (Progress->Error || ClientRead != ClientEcho.size() || ClientEcho != Request.Payload)
            {
                if (!Progress->Error)
                    Progress->Error = std::make_error_code(std::errc::illegal_byte_sequence);
                Progress->FailureText = "stream client echo was incomplete or corrupt";
                co_return;
            }
            Progress->RoundTripNs.push_back(Nanoseconds(Clock::now() - SampleBegin));
            ++Progress->CompletedSamples;
        }
        Progress->Elapsed = Clock::now() - Begin;
        Progress->Bytes = StreamSampleCount * Request.Payload.size() * 2U;
        Progress->Succeeded = true;
    }

    auto RunDatagramWorkload(DatagramWorkloadRequest Request)
        -> Net::awaitable<void>
    {
        const auto Progress = Request.Progress;
        (void)Progress->Started.try_send(boost::system::error_code{});
        boost::system::error_code GateError;
        co_await Request.StartGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
        if (GateError)
        {
            Progress->Error = GateError;
            Progress->FailureText = "datagram start gate failed";
            co_return;
        }

        std::vector<std::byte> ServerPayload(Request.Payload.size());
        std::vector<std::byte> ClientEcho(Request.Payload.size());
        const auto Begin = Clock::now();
        for (std::size_t Sample = 0U; Sample < DatagramSampleCount; ++Sample)
        {
            const auto SampleBegin = Clock::now();
            const auto Sent = co_await Request.Client->Send(Request.Payload, Progress->Error);
            if (Progress->Error || Sent != Request.Payload.size())
            {
                Progress->FailureText = "datagram client send did not complete";
                co_return;
            }
            const auto ServerRead = co_await Request.Server->Receive(ServerPayload, Progress->Error);
            if (Progress->Error || ServerRead != ServerPayload.size() || ServerPayload != Request.Payload)
            {
                if (!Progress->Error)
                    Progress->Error = std::make_error_code(std::errc::illegal_byte_sequence);
                Progress->FailureText = "datagram server receive was incomplete or corrupt";
                co_return;
            }
            const auto Echoed = co_await Request.Server->Send(ServerPayload, Progress->Error);
            if (Progress->Error || Echoed != ServerPayload.size())
            {
                Progress->FailureText = "datagram server echo send did not complete";
                co_return;
            }
            const auto ClientRead = co_await Request.Client->Receive(ClientEcho, Progress->Error);
            if (Progress->Error || ClientRead != ClientEcho.size() || ClientEcho != Request.Payload)
            {
                if (!Progress->Error)
                    Progress->Error = std::make_error_code(std::errc::illegal_byte_sequence);
                Progress->FailureText = "datagram client echo was incomplete or corrupt";
                co_return;
            }
            Progress->RoundTripNs.push_back(Nanoseconds(Clock::now() - SampleBegin));
            ++Progress->CompletedSamples;
        }
        Progress->Elapsed = Clock::now() - Begin;
        Progress->Bytes = DatagramSampleCount * Request.Payload.size() * 2U;
        Progress->Succeeded = true;
    }

    template <typename Operation>
    auto SpawnWorkload(const std::shared_ptr<WorkloadProgress>& Progress, Operation OperationValue)
        -> void
    {
        Progress->Deadline.expires_after(WorkloadDeadline);
        Progress->Deadline.async_wait(
            [Progress](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                Progress->DeadlineExpired = true;
                Progress->Cancellation.emit(Net::cancellation_type::all);
            });
        Net::co_spawn(Progress->ExecutorValue, std::move(OperationValue),
            Net::bind_cancellation_slot(Progress->Cancellation.slot(),
                [Progress](const std::exception_ptr Failure)
                {
                    Progress->Failure = Failure;
                    (void)Progress->Completed.try_send(boost::system::error_code{});
                }));
    }

    auto Percentile(const std::vector<std::int64_t>& Sorted, const double Quantile)
        -> std::int64_t
    {
        if (Sorted.empty())
            return 0;
        const auto Rank = static_cast<std::size_t>(std::ceil(Quantile * static_cast<double>(Sorted.size())));
        return Sorted[std::min(PreviousIndex(Rank), Sorted.size() - 1U)];
    }

    auto SamplesText(const std::vector<std::int64_t>& Samples)
        -> std::string
    {
        std::string Result;
        for (std::size_t Index = 0U; Index < Samples.size(); ++Index)
        {
            if (Index != 0U)
                Result.push_back(',');
            Result.append(std::to_string(Samples[Index]));
        }
        return Result;
    }

    auto PrintSamples(const char* Name, const std::vector<std::int64_t>& Samples)
        -> void
    {
        const auto Text = SamplesText(Samples);
        std::printf("NATIVE_MIXED_WORKLOAD %s_ns=[%s]\n", Name, Text.c_str());
    }

    auto GoodputBytesPerSecond(const WorkloadProgress& Progress)
        -> double
    {
        const auto ElapsedNs = Nanoseconds(Progress.Elapsed);
        if (ElapsedNs == 0)
            return 0.0;
        return static_cast<double>(Progress.Bytes) * 1'000'000'000.0 / static_cast<double>(ElapsedNs);
    }

    auto PrintWorkloadResult(const char* Name, WorkloadProgress& Progress)
        -> void
    {
        std::printf("NATIVE_MIXED_WORKLOAD %s completed_samples=%zu bytes=%zu "
                    "elapsed_ns=%lld deadline_expired=%d deadline_configured_ns=%lld "
                    "error=%d error_message=%s failure_text=%s\n",
            Name, Progress.CompletedSamples, Progress.Bytes,
            static_cast<long long>(Nanoseconds(Progress.Elapsed)), BoolFlagCount(Progress.DeadlineExpired),
            static_cast<long long>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WorkloadDeadline).count()),
            Progress.Error.value(), Progress.Error.message().c_str(), Progress.FailureText.c_str());

        auto Sorted = Progress.RoundTripNs;
        std::sort(Sorted.begin(), Sorted.end());
        PrintSamples(Name, Progress.RoundTripNs);
        if (!Sorted.empty())
        {
            const auto Sum = std::accumulate(Sorted.begin(), Sorted.end(), std::int64_t{0});
            std::printf("NATIVE_MIXED_WORKLOAD %s distribution samples=%zu min_ns=%lld "
                        "avg_ns=%.3f p50_ns=%lld p95_ns=%lld p99_ns=%lld max_ns=%lld\n",
                Name, Sorted.size(), static_cast<long long>(Sorted.front()),
                static_cast<double>(Sum) / static_cast<double>(Sorted.size()),
                static_cast<long long>(Percentile(Sorted, 0.50)),
                static_cast<long long>(Percentile(Sorted, 0.95)),
                static_cast<long long>(Percentile(Sorted, 0.99)), static_cast<long long>(Sorted.back()));
        }
        if (Name == std::string{"stream_b"})
        {
            std::printf("NATIVE_MIXED_WORKLOAD stream_b bidirectional_bytes_per_s=%.3f\n",
                GoodputBytesPerSecond(Progress));
        }
    }

    auto CloseAndDrain(const std::shared_ptr<Scenario> Owner)
        -> Net::awaitable<void>
    {
        Owner->CloseConnections();
        const auto [ClientDrained, ServerDrained] =
            co_await (Owner->Client->Drain() && Owner->Server->Drain());
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Owner->Client->IsRetired());
        EXPECT_TRUE(Owner->Server->IsRetired());
    }

    auto StopAndDrain(std::shared_ptr<Scenario> Owner, const bool AwaitBlockedWrite)
        -> Net::awaitable<void>
    {
        Owner->PrepareStop();
        Owner->CloseConnections();
        if (AwaitBlockedWrite && Owner->BlockedWriter && !Owner->BlockedWriter->Completed.ready())
        {
            (void)co_await Owner->BlockedWriter->Completed.async_receive(Net::use_awaitable);
        }
        co_await CloseAndDrain(Owner);
    }

    auto FailAndStop(std::shared_ptr<Scenario> Owner, const bool AwaitBlockedWrite, const char* Message)
        -> Net::awaitable<void>
    {
        ADD_FAILURE() << Message;
        co_await StopAndDrain(std::move(Owner), AwaitBlockedWrite);
    }

    auto VerifyCompletedWorkload(const WorkloadProgress& Progress, ExpectedWorkload Expected)
        -> void
    {
        EXPECT_FALSE(Progress.Failure) << Expected.Name << " coroutine failed";
        EXPECT_FALSE(Progress.DeadlineExpired) << Expected.Name << " exceeded its configured deadline";
        EXPECT_TRUE(Progress.Succeeded) << Expected.Name << ": " << Progress.FailureText;
        EXPECT_EQ(Progress.Error, std::error_code{}) << Expected.Name << ": " << Progress.FailureText;
        EXPECT_EQ(Progress.CompletedSamples, Expected.Samples) << Expected.Name;
        EXPECT_EQ(Progress.Bytes, Expected.Bytes) << Expected.Name;
    }

    auto RunMixedWorkload(std::shared_ptr<Scenario> Owner)
        -> Net::awaitable<void>
    {
        Owner->Server->Start();
        Owner->Client->Start();
        const auto Handshake = co_await (Owner->Server->WaitHandshake() && Owner->Client->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await FailAndStop(std::move(Owner), false, "native QUIC handshake failed");
            co_return;
        }

        auto OpenedA = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        EXPECT_TRUE(OpenedA);
        if (!OpenedA)
        {
            co_await FailAndStop(std::move(Owner), false, "failed to open blocked stream A");
            co_return;
        }
        std::tie(Owner->ClientA, Owner->ServerA) = std::move(*OpenedA);

        auto OpenedB = co_await OpenAndAcceptBidirectionalStreams(Owner->Client, Owner->Server);
        EXPECT_TRUE(OpenedB);
        if (!OpenedB)
        {
            co_await FailAndStop(std::move(Owner), false, "failed to open workload stream B");
            co_return;
        }
        std::tie(Owner->ClientB, Owner->ServerB) = std::move(*OpenedB);
        std::array<std::byte, 1> Marker{};
        std::error_code MarkerError;
        EXPECT_EQ(co_await Owner->ServerB->Read(Marker, MarkerError), Marker.size());
        EXPECT_FALSE(MarkerError);
        EXPECT_EQ(Marker[0], std::byte{0x5A});
        if (MarkerError || Marker[0] != std::byte{0x5A})
        {
            co_await FailAndStop(std::move(Owner), false, "stream B announcement was not received");
            co_return;
        }

        Owner->ClientDatagram = Owner->Client->Datagram();
        Owner->ServerDatagram = Owner->Server->Datagram();
        auto NativeDatagram = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Owner->ClientDatagram);
        EXPECT_TRUE(Owner->ClientDatagram);
        EXPECT_TRUE(Owner->ServerDatagram);
        EXPECT_TRUE(NativeDatagram);
        if (!Owner->ClientDatagram || !Owner->ServerDatagram || !NativeDatagram)
        {
            co_await FailAndStop(std::move(Owner), false, "native datagram provider unavailable");
            co_return;
        }
        Owner->Connection = Quic::Detail::DgSendAcc::Owner(*NativeDatagram);
        EXPECT_TRUE(Owner->Connection);
        if (!Owner->Connection)
        {
            co_await FailAndStop(std::move(Owner), false, "native connection owner unavailable");
            co_return;
        }

        Owner->BlockedWriter = std::make_shared<BlockedWrite>(Owner->ExecutorValue);
        Owner->BlockedWriter->Writer = Owner->ClientA;
        Owner->BlockedWriter->Reader = Owner->ServerA;
        SpawnBlockedWrite(Owner);
        (void)co_await Owner->BlockedWriter->Started.async_receive(Net::use_awaitable);
        const auto Before = co_await WaitForBlockedStream(*Owner);
        Owner->BeforeBlocked = Before;
        PrintBlockedObservation("before", Before);
        EXPECT_TRUE(Before.IsUsable()) << "stream A did not reach the required credit-blocked precondition";
        if (!Before.IsUsable())
        {
            co_await FailAndStop(std::move(Owner), true, "blocked-stream precondition was not reached");
            co_return;
        }

        Owner->StreamProgress = std::make_shared<WorkloadProgress>(Owner->ExecutorValue);
        Owner->DatagramProgress = std::make_shared<WorkloadProgress>(Owner->ExecutorValue);
        auto StartGate = std::make_shared<DatagramSignal>(Owner->ExecutorValue, 2U);
        SpawnWorkload(Owner->StreamProgress,
            RunStreamWorkload(StreamWorkloadRequest{Owner->StreamProgress, Owner->ClientB, Owner->ServerB,
                StartGate, MakePayload(StreamPayloadBytes, 0x3CU)}));
        SpawnWorkload(Owner->DatagramProgress,
            RunDatagramWorkload(DatagramWorkloadRequest{Owner->DatagramProgress, Owner->ClientDatagram,
                Owner->ServerDatagram, StartGate, MakePayload(DatagramPayloadBytes, 0x96U)}));
        (void)co_await Owner->StreamProgress->Started.async_receive(Net::use_awaitable);
        (void)co_await Owner->DatagramProgress->Started.async_receive(Net::use_awaitable);
        EXPECT_TRUE(StartGate->try_send(boost::system::error_code{}));
        EXPECT_TRUE(StartGate->try_send(boost::system::error_code{}));

        (void)co_await Owner->StreamProgress->Completed.async_receive(Net::use_awaitable);
        (void)co_await Owner->DatagramProgress->Completed.async_receive(Net::use_awaitable);
        StartGate->close();
        (void)Owner->StreamProgress->Deadline.cancel();
        (void)Owner->DatagramProgress->Deadline.cancel();

        PrintWorkloadResult("stream_b", *Owner->StreamProgress);
        PrintWorkloadResult("datagram", *Owner->DatagramProgress);
        const auto After = ObserveBlocked(*Owner);
        Owner->AfterBlocked = After;
        PrintBlockedObservation("after", After);

        VerifyCompletedWorkload(*Owner->StreamProgress,
            ExpectedWorkload{"stream_b", StreamSampleCount * StreamPayloadBytes * 2U, StreamSampleCount});
        VerifyCompletedWorkload(*Owner->DatagramProgress,
            ExpectedWorkload{"datagram", DatagramSampleCount * DatagramPayloadBytes * 2U,
                DatagramSampleCount});
        EXPECT_TRUE(After.IsUsable())
            << "stream A did not remain credit-blocked through the measured workload";
        EXPECT_FALSE(After.ACompleted);
        std::printf("NATIVE_MIXED_WORKLOAD result a_blocked_before=1 a_blocked_after=%d "
                    "stream_b_completed=%d datagram_completed=%d "
                    "performance_threshold_applied=0 executor_count=1 transport=loopback\n",
            !After.ACompleted, BoolFlagCount(Owner->StreamProgress->Succeeded),
            BoolFlagCount(Owner->DatagramProgress->Succeeded));
        std::fflush(stdout);
        co_await StopAndDrain(std::move(Owner), true);
    }

    TEST(NativeQuicLoopback, MixedStreamDatagramWorkloadWhileStreamCreditBlocked)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        auto Owner = std::make_shared<Scenario>(Ioc.get_executor(), Peers.Client, Peers.Server);
        const auto StopPeers = [Owner]()
        {
            Owner->PrepareStop();
            Owner->CloseConnections();
        };
        RunLoopback(Ioc, RunMixedWorkload(Owner), LoopbackLifecycle{StopPeers, StopPeers, LoopbackDeadline});
        if (Owner->StreamProgress && Owner->DatagramProgress)
        {
            auto SortedDatagramSamples = Owner->DatagramProgress->RoundTripNs;
            std::sort(SortedDatagramSamples.begin(), SortedDatagramSamples.end());
            ::testing::Test::RecordProperty("stream_b_round_trip_ns",
                SamplesText(Owner->StreamProgress->RoundTripNs));
            ::testing::Test::RecordProperty("datagram_round_trip_ns",
                SamplesText(Owner->DatagramProgress->RoundTripNs));
            ::testing::Test::RecordProperty("stream_b_bytes", std::to_string(Owner->StreamProgress->Bytes));
            ::testing::Test::RecordProperty("stream_b_elapsed_ns",
                std::to_string(Nanoseconds(Owner->StreamProgress->Elapsed)));
            ::testing::Test::RecordProperty("stream_b_bytes_per_s",
                std::to_string(GoodputBytesPerSecond(*Owner->StreamProgress)));
            ::testing::Test::RecordProperty("stream_b_completed_samples",
                std::to_string(Owner->StreamProgress->CompletedSamples));
            ::testing::Test::RecordProperty("datagram_completed_samples",
                std::to_string(Owner->DatagramProgress->CompletedSamples));
            ::testing::Test::RecordProperty("datagram_p50_ns",
                std::to_string(Percentile(SortedDatagramSamples, 0.50)));
            ::testing::Test::RecordProperty("datagram_p95_ns",
                std::to_string(Percentile(SortedDatagramSamples, 0.95)));
            ::testing::Test::RecordProperty("datagram_p99_ns",
                std::to_string(Percentile(SortedDatagramSamples, 0.99)));
            ::testing::Test::RecordProperty("datagram_max_ns",
                std::to_string(LastSampleOrZero(SortedDatagramSamples)));
        }
        ::testing::Test::RecordProperty("a_stream_credit_before",
            std::to_string(Owner->BeforeBlocked.AStreamCredit));
        ::testing::Test::RecordProperty("a_stream_credit_after",
            std::to_string(Owner->AfterBlocked.AStreamCredit));
        ::testing::Test::RecordProperty("connection_credit_before",
            std::to_string(Owner->BeforeBlocked.ConnectionCredit));
        ::testing::Test::RecordProperty("connection_credit_after",
            std::to_string(Owner->AfterBlocked.ConnectionCredit));
        ::testing::Test::RecordProperty("a_server_read_calls", "0");
        ::testing::Test::RecordProperty("executor_count", "1");
        ::testing::Test::RecordProperty("transport", "native-loopback");
        ::testing::Test::RecordProperty("performance_threshold_applied", "false");
    }
} // namespace
