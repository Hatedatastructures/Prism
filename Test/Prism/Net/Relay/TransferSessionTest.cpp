/** @file TransferSessionTest.cpp @brief 真实 socket 移交后的中继与取消退休。 */
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Contract/Services/FirstTransferObserver.hpp>
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Replay.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <utility>

#include "TransferSessionTestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Prism::Test::Relay::ReadArmedTransmission;

    class FirstDownloadSignal final : public Prism::Contract::Services::FirstTransferObserver
    {
    public:
        explicit FirstDownloadSignal(Signal& Ready) noexcept : Ready_(Ready)
        {
        }

        auto OnFirstTransfer(const std::size_t Direction) noexcept -> void override
        {
            if (Direction == 1U)
                (void)Ready_.try_send(boost::system::error_code{});
        }

    private:
        Signal& Ready_;
    };

    class RecordingTrafficSink final : public Prism::Foundation::TrafficSink
    {
    public:
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept -> void override
        {
            if (Count_ < Events_.size())
                Events_[Count_++] = Event;
            else
                Overflowed_ = true;
        }

        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Count() const noexcept -> std::size_t
        {
            return Count_;
        }
        [[nodiscard]] auto Event(const std::size_t Index) const noexcept
            -> const Prism::Foundation::TrafficEvent&
        {
            return Events_[Index];
        }
        [[nodiscard]] auto Overflowed() const noexcept -> bool
        {
            return Overflowed_;
        }

    private:
        std::array<Prism::Foundation::TrafficEvent, 16> Events_{};
        std::size_t Count_{0};
        bool Overflowed_{false};
    };

    class ThrowingExecutorTransmission final : public Prism::Transmission
    {
    public:
        explicit ThrowingExecutorTransmission(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : Transmission(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            ++ExecutorCalls_;
            throw std::bad_alloc{};
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto ExecutorCalls() const noexcept -> std::size_t
        {
            return ExecutorCalls_;
        }

        [[nodiscard]] auto ReadStarted() const noexcept -> bool { return ReadStarted_; }
        [[nodiscard]] auto WriteStarted() const noexcept -> bool { return WriteStarted_; }
        [[nodiscard]] auto ShutdownStarted() const noexcept -> bool { return ShutdownStarted_; }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            ReadStarted_ = true;
            PostResult(Inner_->Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::ResourceUnavailable}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            WriteStarted_ = true;
            PostResult(Inner_->Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::ResourceUnavailable}});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            ShutdownStarted_ = true;
            PostResult(Inner_->Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::ResourceUnavailable}});
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        std::shared_ptr<Prism::Transport::Reliable> Inner_;
        mutable std::size_t ExecutorCalls_{0};
        bool ReadStarted_{false};
        bool WriteStarted_{false};
        bool ShutdownStarted_{false};
    };

    struct TransferScenario final
    {
        explicit TransferScenario(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), FirstClient(Executor),
              SecondClient(Executor), Done(Executor, 1), Bytes(std::make_shared<Prism::Memory::BytePool>()),
              Traffic(std::make_shared<RecordingTrafficSink>()),
              Buffers(std::make_shared<Prism::Transport::BufferPool>(Bytes)), Observation{Traffic, {}}
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket FirstClient;
        Tcp::socket SecondClient;
        Signal Done;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<RecordingTrafficSink> Traffic;
        std::shared_ptr<Prism::Transport::BufferPool> Buffers;
        Prism::Foundation::TrafficObservation Observation;
        std::shared_ptr<Prism::Transport::Reliable> First;
        std::shared_ptr<Prism::Transport::Reliable> Second;
        std::shared_ptr<Prism::Transport::ReplayTransmission> ReplayFirst;
        std::shared_ptr<ThrowingExecutorTransmission> FaultingOutbound;
        Prism::Network::Relay::Result Output;
        std::exception_ptr Error;
    };

    auto ExpectTrafficTotals(const TransferScenario& State) -> void
    {
        std::size_t Upload = 0;
        std::size_t Download = 0;
        for (std::size_t Index = 0; Index < State.Traffic->Count(); ++Index)
        {
            const auto& Event = State.Traffic->Event(Index);
            if (Event.Kind != Prism::Foundation::TrafficEventKind::Bytes)
                continue;
            Upload += Event.Up;
            Download += Event.Down;
        }
        EXPECT_FALSE(State.Traffic->Overflowed());
        EXPECT_EQ(Upload, State.Output.Total[0]);
        EXPECT_EQ(Download, State.Output.Total[1]);
        if (State.Output.Total[0] != 0U)
            EXPECT_GT(Upload, 0U);
        if (State.Output.Total[1] != 0U)
            EXPECT_GT(Download, 0U);
    }

    [[nodiscard]] auto ConnectPair(const std::shared_ptr<TransferScenario> State)
        -> Net::awaitable<void>
    {
        const auto Endpoint = State->Acceptor.local_endpoint();
        co_await State->FirstClient.async_connect(Endpoint, Net::use_awaitable);
        auto First = co_await State->Acceptor.async_accept(Net::use_awaitable);
        co_await State->SecondClient.async_connect(Endpoint, Net::use_awaitable);
        auto Second = co_await State->Acceptor.async_accept(Net::use_awaitable);
        State->First = std::make_shared<Prism::Transport::Reliable>(std::move(First));
        State->Second = std::make_shared<Prism::Transport::Reliable>(std::move(Second));
    }

    [[nodiscard]] auto PrepareCommittedReplayFirst(const std::shared_ptr<TransferScenario> State) -> bool
    {
        auto Created = Prism::Transport::ReplayTransmission::Create(State->First,
            {.MaxBytes = 16U * 1024U,
                .Mode = Prism::Transport::ReplayMode::Candidate,
                .Bytes = State->Bytes});
        EXPECT_TRUE(Created);
        if (!Created)
            return false;
        State->ReplayFirst = std::move(*Created);
        State->ReplayFirst->Commit();
        EXPECT_FALSE(State->ReplayFirst->CanRewind());
        return true;
    }

    auto CloseTransferScenario(const std::shared_ptr<TransferScenario> State) -> void
    {
        boost::system::error_code Error;
        State->FirstClient.close(Error);
        Error.clear();
        State->SecondClient.close(Error);
    }

    [[nodiscard]] auto WaitForPendingArmedRead(
        const std::shared_ptr<ReadArmedTransmission>& Observed) -> Net::awaitable<void>
    {
        for (;;)
        {
            co_await Observed->ArmedReads().async_receive(Net::use_awaitable);
            if (Observed->HasPendingArmedRead())
                co_return;
        }
    }

    [[nodiscard]] auto TransferReplayMixedHalfClose(const std::shared_ptr<TransferScenario> State)
        -> Net::awaitable<void>
    {
        State->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{16U * 1024U, 8U});
        State->Buffers = std::make_shared<Prism::Transport::BufferPool>(State->Bytes);
        co_await ConnectPair(State);
        if (!PrepareCommittedReplayFirst(State))
        {
            EXPECT_TRUE(State->First->Close());
            EXPECT_TRUE(State->Second->Close());
            EXPECT_TRUE(co_await State->First->Activity()->Drain());
            EXPECT_TRUE(co_await State->Second->Activity()->Drain());
            CloseTransferScenario(State);
            co_return;
        }

        const auto Executor = co_await Net::this_coro::executor;
        Signal Downloaded(Executor, 1);
        Prism::Network::Relay::Request Request{.Inbound = State->ReplayFirst,
            .Outbound = State->Second,
            .BufferSize = 16U * 1024U,
            .Observation = State->Observation,
            .Bytes = State->Bytes,
            .FirstTransfer = std::make_shared<FirstDownloadSignal>(Downloaded),
            .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        const std::array Payload{std::byte{0x41}, std::byte{0x00}, std::byte{0xff}, std::byte{0x42}};
        const std::array Reply{std::byte{0x51}, std::byte{0x52}, std::byte{0x53}};
        std::array<std::byte, Payload.size()> ReceivedPayload{};
        std::array<std::byte, Reply.size()> ReceivedReply{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Payload), Net::use_awaitable);
        boost::system::error_code Error;
        State->FirstClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        co_await Net::async_read(State->SecondClient, Net::buffer(ReceivedPayload), Net::use_awaitable);
        EXPECT_EQ(ReceivedPayload, Payload);
        std::array<std::byte, 1> Probe{};
        co_await State->SecondClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        // 首端 payload 与 EOF 已到达，反向仍开放；混合回退不得提前恢复 blocking 模式。
#ifdef _WIN32
        EXPECT_TRUE(State->Second->NativeSocket().non_blocking());
#endif

        Error.clear();
        co_await Net::async_write(State->SecondClient, Net::buffer(Reply), Net::use_awaitable);
        co_await Downloaded.async_receive(Net::use_awaitable);
        co_await Net::async_read(State->FirstClient, Net::buffer(ReceivedReply), Net::use_awaitable);
        EXPECT_EQ(ReceivedReply, Reply);
        EXPECT_GE(State->Bytes->UsedBytes(), 16U * 1024U);
        // 首次转发已确认；等待实际的两秒空闲回收期限。
        Net::steady_timer Idle(Executor);
        Idle.expires_after(std::chrono::milliseconds(2500));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);
        const std::array ReplyAgain{std::byte{0x54}};
        co_await Net::async_write(State->SecondClient, Net::buffer(ReplyAgain), Net::use_awaitable);
        co_await Net::async_read(State->FirstClient, Net::buffer(Probe), Net::use_awaitable);
        EXPECT_EQ(Probe, ReplyAgain);
        EXPECT_EQ(State->Bytes->UsedBytes(), 16U * 1024U);
        State->SecondClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Error.clear();
        co_await State->FirstClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_FALSE(State->Output.Failure.Failed());
        EXPECT_EQ(State->Output.Total[0], Payload.size());
        EXPECT_EQ(State->Output.Total[1], Reply.size() + ReplyAgain.size());
        ExpectTrafficTotals(*State);
        EXPECT_TRUE(State->ReplayFirst->Activity()->IsRetired());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_TRUE(co_await State->ReplayFirst->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->First->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->Second->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->ReplayFirst->Activity()->Drain());
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(co_await State->Second->Activity()->Drain());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);
        CloseTransferScenario(State);
    }

    [[nodiscard]] auto CancelBothSidesOfReplayMixedRetiresResources(
        const std::shared_ptr<TransferScenario> State) -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        if (!PrepareCommittedReplayFirst(State))
        {
            EXPECT_TRUE(State->First->Close());
            EXPECT_TRUE(State->Second->Close());
            EXPECT_TRUE(co_await State->First->Activity()->Drain());
            EXPECT_TRUE(co_await State->Second->Activity()->Drain());
            CloseTransferScenario(State);
            co_return;
        }

        const auto Executor = co_await Net::this_coro::executor;
        Signal Downloaded(Executor, 1);
        Prism::Network::Relay::Request Request{.Inbound = State->ReplayFirst,
            .Outbound = State->Second,
            .BufferSize = 16U * 1024U,
            .Observation = State->Observation,
            .Bytes = State->Bytes,
            .FirstTransfer = std::make_shared<FirstDownloadSignal>(Downloaded),
            .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        const std::array Payload{std::byte{0x61}, std::byte{0x00}, std::byte{0x62}};
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        const std::array Reply{std::byte{0x73}};
        std::array<std::byte, 1> ReceivedReply{};
        co_await Net::async_write(State->SecondClient, Net::buffer(Reply), Net::use_awaitable);
        co_await Downloaded.async_receive(Net::use_awaitable);
        co_await Net::async_read(State->FirstClient, Net::buffer(ReceivedReply), Net::use_awaitable);
        EXPECT_EQ(ReceivedReply, Reply);
        // 历史记录：仅取消 Replay 入站侧曾触发既有 60 秒超时。现有证据尚不能证明
        // 是操作尚未开始造成竞态，还是混合回退未传播取消；本场景明确同时取消两侧活动端。
        EXPECT_TRUE(State->ReplayFirst->Cancel());
        EXPECT_TRUE(State->Second->Cancel());

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Output.Total[0], Payload.size());
        EXPECT_EQ(State->Output.Total[1], Reply.size());
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::Canceled);
        ExpectTrafficTotals(*State);
        EXPECT_TRUE(State->ReplayFirst->Activity()->IsRetired());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_TRUE(co_await State->ReplayFirst->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->First->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->Second->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->ReplayFirst->Activity()->Drain());
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(co_await State->Second->Activity()->Drain());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);

        boost::system::error_code Error;
        std::array<std::byte, 1> Probe{};
        co_await State->FirstClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        Error.clear();
        co_await State->SecondClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        CloseTransferScenario(State);
    }

    [[nodiscard]] auto CancelReplayAfterSecondArmedRead(const std::shared_ptr<TransferScenario> State)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        auto Observed = std::make_shared<ReadArmedTransmission>(State->First);
        auto Created = Prism::Transport::ReplayTransmission::Create(Observed,
            {.MaxBytes = 16U * 1024U,
                .Mode = Prism::Transport::ReplayMode::Candidate,
                .Bytes = State->Bytes});
        EXPECT_TRUE(Created);
        if (!Created)
        {
            EXPECT_TRUE(State->First->Close());
            EXPECT_TRUE(State->Second->Close());
            EXPECT_TRUE(co_await State->First->Activity()->Drain());
            EXPECT_TRUE(co_await State->Second->Activity()->Drain());
            CloseTransferScenario(State);
            co_return;
        }
        State->ReplayFirst = std::move(*Created);
        State->ReplayFirst->Commit();
        EXPECT_FALSE(State->ReplayFirst->CanRewind());

        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{.Inbound = State->ReplayFirst,
            .Outbound = State->Second,
            .BufferSize = 16U * 1024U,
            .Observation = State->Observation,
            .Bytes = State->Bytes,
            .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        co_await WaitForPendingArmedRead(Observed);
        const std::array Payload{std::byte{0x71}, std::byte{0x00}, std::byte{0x72}};
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        co_await WaitForPendingArmedRead(Observed);

        EXPECT_TRUE(State->ReplayFirst->Cancel());
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Output.Total[0], Payload.size());
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Output.DirectionFailure[0].Code, Prism::Fault::Code::Canceled);
        ExpectTrafficTotals(*State);
        EXPECT_TRUE(State->ReplayFirst->Activity()->IsRetired());
        EXPECT_TRUE(Observed->Activity()->IsRetired());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_TRUE(co_await State->ReplayFirst->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Observed->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->First->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->Second->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->ReplayFirst->Activity()->Drain());
        EXPECT_TRUE(co_await Observed->Activity()->Drain());
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(co_await State->Second->Activity()->Drain());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);

        boost::system::error_code Error;
        std::array<std::byte, 1> Probe{};
        co_await State->FirstClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        Error.clear();
        co_await State->SecondClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        CloseTransferScenario(State);
    }

    [[nodiscard]] auto TransferAndCancel(const std::shared_ptr<TransferScenario> State)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{
            .Inbound = State->First, .Outbound = State->Second, .BufferSize = 16U * 1024U,
            .Observation = State->Observation, .Bytes = State->Bytes, .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        const std::array Payload{std::byte{0x41}, std::byte{0x00}, std::byte{0xff}, std::byte{0x42}};
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        EXPECT_FALSE(State->First->IsOpen());
        EXPECT_FALSE(State->Second->IsOpen());
        EXPECT_TRUE(State->First->Cancel());
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Output.Total[0], Payload.size());
        ExpectTrafficTotals(*State);
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        boost::system::error_code Error;
        State->FirstClient.close(Error);
        State->SecondClient.close(Error);
    }

    [[nodiscard]] auto TransferTerminal(const std::shared_ptr<TransferScenario> State, const bool Conflicting)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        Prism::SharedTransmission Root = State->First;
        if (Conflicting)
        {
            auto Inner = Prism::Transport::PreviewTransport::Create(
                State->First, {{}, State->Bytes, {Prism::Fault::Code::ConnectionReset}});
            EXPECT_TRUE(Inner);
            if (!Inner)
            {
                EXPECT_TRUE(State->First->Close());
                EXPECT_TRUE(State->Second->Close());
                EXPECT_TRUE(co_await State->First->Activity()->Drain());
                EXPECT_TRUE(co_await State->Second->Activity()->Drain());
                co_return;
            }
            Root = *Inner;
        }
        const std::array Payload{std::byte{0x41}, std::byte{0x42}};
        auto Input = Prism::Transport::PreviewTransport::Create(
            Root, {Payload, State->Bytes, {Prism::Fault::Code::Eof}});
        EXPECT_TRUE(Input);
        if (!Input)
        {
            EXPECT_TRUE(Root->Close());
            EXPECT_TRUE(State->Second->Close());
            EXPECT_TRUE(co_await Root->Activity()->Drain());
            EXPECT_TRUE(co_await State->Second->Activity()->Drain());
            co_return;
        }
        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{
            .Inbound = *Input, .Outbound = State->Second, .BufferSize = 16U * 1024U,
            .Observation = State->Observation, .Bytes = State->Bytes, .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_read(State->SecondClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        boost::system::error_code Error;
        co_await State->SecondClient.async_read_some(Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        EXPECT_FALSE(State->First->IsOpen());
        EXPECT_FALSE(State->Second->IsOpen());
        const std::array Reply{std::byte{0x51}, std::byte{0x52}};
        co_await Net::async_write(State->SecondClient, Net::buffer(Reply), Net::use_awaitable);
        State->SecondClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        co_await Net::async_read(State->FirstClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Reply);
        co_await State->FirstClient.async_read_some(Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_FALSE(State->Output.Failure.Failed());
        EXPECT_EQ(State->Output.Total[0], Payload.size());
        EXPECT_EQ(State->Output.Total[1], Reply.size());
        ExpectTrafficTotals(*State);
        EXPECT_TRUE((*Input)->Activity()->IsRetired());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        State->FirstClient.close(Error);
        State->SecondClient.close(Error);
    }

    [[nodiscard]] auto TransferExecutorResourceFailure(const std::shared_ptr<TransferScenario> State)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        State->FaultingOutbound = std::make_shared<ThrowingExecutorTransmission>(State->Second);
        const auto Executor = co_await Net::this_coro::executor;
        const auto InboundActivity = State->First->Activity();
        const auto WrapperActivity = State->FaultingOutbound->Activity();
        const auto OutboundActivity = State->Second->Activity();
        Prism::Network::Relay::Request Request{
            .Inbound = State->First, .Outbound = State->FaultingOutbound, .BufferSize = 16U * 1024U,
            .Observation = State->Observation, .Bytes = State->Bytes, .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(State->Output.DirectionFailure[1].Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(State->FaultingOutbound->ExecutorCalls(), 1U);
        EXPECT_FALSE(State->FaultingOutbound->ReadStarted());
        EXPECT_FALSE(State->FaultingOutbound->WriteStarted());
        EXPECT_FALSE(State->FaultingOutbound->ShutdownStarted());
        EXPECT_TRUE(InboundActivity->IsRetired());
        EXPECT_TRUE(WrapperActivity->IsRetired());

        EXPECT_TRUE(co_await State->First->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->FaultingOutbound->AwaitCloseDispatch());
        EXPECT_TRUE(co_await State->Second->AwaitCloseDispatch());
        EXPECT_TRUE(co_await InboundActivity->Drain());
        EXPECT_TRUE(co_await WrapperActivity->Drain());
        EXPECT_TRUE(co_await OutboundActivity->Drain());
        EXPECT_FALSE(State->First->IsOpen());
        EXPECT_FALSE(State->FaultingOutbound->IsOpen());
        EXPECT_FALSE(State->Second->IsOpen());
        EXPECT_TRUE(InboundActivity->IsRetired());
        EXPECT_TRUE(WrapperActivity->IsRetired());
        EXPECT_TRUE(OutboundActivity->IsRetired());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);

        boost::system::error_code Error;
        std::array<std::byte, 1> Probe{};
        co_await State->FirstClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        co_await State->SecondClient.async_read_some(Net::buffer(Probe),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        State->FirstClient.close(Error);
        State->SecondClient.close(Error);
    }

} // namespace

TEST(StreamRelayTransfer, TerminalPrefixUsesProductionTransferAndPreservesHalfClose)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferTerminal(State, false), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, ConflictingTerminalsDeliverOuterWireAndEof)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferTerminal(State, true), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, CancelRetiresBothTransferredSockets)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferAndCancel(State), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, CancelRetiresWithCustomClosingStorage)
{
    auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
    const auto InitialPending = ProcessStorage->Pending();
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
    auto Context = Prism::Executor::ContextOwner::Create(Storage);
    auto Strand = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferAndCancel(State), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Context->Io.run();
    if (Error) std::rethrow_exception(Error);
    EXPECT_EQ(Storage->Pending(), 0U);
    EXPECT_EQ(ProcessStorage->Pending(), InitialPending);
}

TEST(StreamRelayTransfer, OutboundExecutorResourceFailureClosesAndDrainsWithoutStartingIo)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferExecutorResourceFailure(State), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, ReplayMixedPathPreservesBidirectionalHalfCloseAndDrain)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, TransferReplayMixedHalfClose(State), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, ReplayMixedPathBilateralCancellationRetiresResources)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, CancelBothSidesOfReplayMixedRetiresResources(State),
        [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(StreamRelayTransfer, ReplayCancellationWaitsForArmedReadAndRetiresResources)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TransferScenario>(Strand);
    std::exception_ptr Error;
    Net::co_spawn(Strand, CancelReplayAfterSecondArmedRead(State), [&Error](std::exception_ptr Failure)
    {
        Error = std::move(Failure);
    });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

