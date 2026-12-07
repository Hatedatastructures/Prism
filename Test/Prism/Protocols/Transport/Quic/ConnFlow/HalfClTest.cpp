/**
 * @file HalfClTest.cpp
 * @brief 测试 QUIC 流适配器的 FIN、半关闭和终态处理。
 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/execution/blocking.hpp>
#include <boost/asio/execution/context.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    constexpr std::size_t RelayBufferSize{64U};

    /** @brief 将内存传输适配为可计数调用的 QUIC 流提供者。 */
    class MemoryStreamProvider : public Prism::Quic::StreamProvider
    {
    public:
        explicit MemoryStreamProvider(Prism::SharedIoTransport Inner,
            Net::any_io_executor OverrideExecutor = {})
            : Inner_(std::move(Inner)), OverrideExecutor_(std::move(OverrideExecutor))
        {
        }

        /**
         * @brief 获取测试提供者使用的执行器。
         * @return 优先返回覆盖执行器，否则返回底层执行器或空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (OverrideExecutor_)
            {
                return OverrideExecutor_;
            }
            if (Inner_)
            {
                return Inner_->Executor();
            }
            return Net::any_io_executor{};
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteCalls_;
        }

        [[nodiscard]] auto ShutdownWriteCalls() const noexcept
            -> std::size_t
        {
            return ShutdownWriteCalls_;
        }

        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ++ReadCalls_;
            if (!Inner_)
            {
                ErrorCode = std::make_error_code(std::errc::bad_file_descriptor);
                co_return 0U;
            }
            const auto Part = co_await Inner_->ReadSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Part.Failure);
            co_return Part.Bytes;
        }

        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ++WriteCalls_;
            if (!Inner_)
            {
                ErrorCode = std::make_error_code(std::errc::bad_file_descriptor);
                co_return 0U;
            }
            const auto Part = co_await Inner_->WriteSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Part.Failure);
            co_return Part.Bytes;
        }

        [[nodiscard]] auto Close()
            -> ControlResult override
        {
            if (!Inner_)
                return {};
            return Inner_->Close();
        }

        /**
         * @brief 获取底层载体的活动回执。
         * @return 底层回执；没有底层载体时为空。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            if (Inner_)
            {
                return Inner_->Activity();
            }
            return nullptr;
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ShutdownResult> override
        {
            ++ShutdownWriteCalls_;
            if (!Inner_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return co_await Inner_->WriteShutdown();
        }

        [[nodiscard]] auto WaitForWriteAcknowledgement()
            -> Net::awaitable<ShutdownResult> override
        {
            co_return ShutdownResult{};
        }

        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return 1;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return !Inner_ || !Inner_->IsOpen();
        }

    private:
        Prism::SharedIoTransport Inner_;
        Net::any_io_executor OverrideExecutor_;
        std::size_t ReadCalls_{0U};
        std::size_t WriteCalls_{0U};
        std::size_t ShutdownWriteCalls_{0U};
    };

    /** @brief 保存测试执行器的投递次数和拒绝次数。 */
    struct SubmissionFailureTrace final
    {
        std::atomic<std::size_t> Calls{0U};
        std::atomic<std::size_t> Rejected{0U};
        std::atomic<bool> Armed{false};
    };

    /** @brief 只拒绝正式前门投递后的第一次 co_spawn 调度。 */
    struct RejectShutdownExecutor final
    {
        Net::io_context* Context;
        std::shared_ptr<SubmissionFailureTrace> Trace;

        template <class Work>
        auto execute(Work&& Value) const
            -> void
        {
            if (Trace->Armed.load(std::memory_order_acquire))
            {
                const auto Count = Trace->Calls.fetch_add(1U, std::memory_order_acq_rel) + 1U;
                if (Count == 3U)
                {
                    Trace->Rejected.fetch_add(1U, std::memory_order_relaxed);
                    throw std::system_error(std::make_error_code(std::errc::permission_denied));
                }
            }
            Net::post(*Context, std::forward<Work>(Value));
        }

        [[nodiscard]] auto query(Net::execution::context_t) const noexcept
            -> Net::execution_context&
        {
            return *Context;
        }

        [[nodiscard]] static constexpr auto query(Net::execution::blocking_t) noexcept
            -> Net::execution::blocking_t::never_t
        {
            return Net::execution::blocking.never;
        }

        friend auto operator==(const RejectShutdownExecutor& Left,
            const RejectShutdownExecutor& Right) noexcept -> bool
        {
            return Left.Context == Right.Context && Left.Trace == Right.Trace;
        }

        friend auto operator!=(const RejectShutdownExecutor& Left,
            const RejectShutdownExecutor& Right) noexcept -> bool
        {
            return !(Left == Right);
        }
    };

    using ShutdownSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 暂停写半关闭，直到测试释放许可。 */
    class HeldShutdownProvider final : public MemoryStreamProvider
    {
    public:
        HeldShutdownProvider(Prism::SharedIoTransport Inner, Net::any_io_executor Executor)
            : MemoryStreamProvider(std::move(Inner)), Started(Executor, 1), Release(std::move(Executor), 1)
        {
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ShutdownResult> override
        {
            (void)Started.try_send(boost::system::error_code{});
            co_await Release.async_receive(Net::use_awaitable);
            auto Result = co_await MemoryStreamProvider::ShutdownWrite();
            Finished = true;
            co_return Result;
        }

        ShutdownSignal Started;
        ShutdownSignal Release;
        bool Finished{false};
    };

    /** @brief 保存中继对端收到的请求和响应。 */
    struct PeerResult final
    {
        std::vector<std::byte> Request;
        std::vector<std::byte> Response;
    };

    /** @brief 保存中继和对端协程的结果。 */
    struct RelayOutcome final
    {
        Prism::Network::Relay::Result Relay;
        PeerResult Peer;
    };

    /** @brief 保存缓冲数据、终态读取和适配器退休结果。 */
    struct AdapterReadOutcome final
    {
        std::array<std::byte, 4> FirstBuffer{};
        Prism::IoResult Empty;
        Prism::IoResult Buffered;
        Prism::IoResult Terminal;
        bool Closed{false};
        bool Retired{false};
    };

    /** @brief 保存初始终态下读写、半关闭和退休的观察结果。 */
    struct InitialTerminalOutcome final
    {
        Prism::IoResult EmptyRead;
        Prism::IoResult FirstRead;
        Prism::IoResult SecondRead;
        Prism::IoResult Write;
        bool Shutdown{false};
        bool Closed{false};
        bool Retired{false};
        std::size_t ReadCalls{0U};
        std::size_t WriteCalls{0U};
        std::size_t ShutdownWriteCalls{0U};
    };

    /** @brief 保存写半关闭回执、重试和退休结果。 */
    struct ShutdownOutcome final
    {
        Prism::IoResult Receipt;
        std::size_t Calls{0U};
        std::size_t CallsBeforeRelease{0U};
        std::size_t ProviderCallsBeforeRetry{0U};
        std::size_t ProviderCallsAfterRetry{0U};
        std::size_t Rejections{0U};
        bool Async{false};
        bool Pending{false};
        bool FinishedBeforeCallback{false};
        bool RetrySucceeded{false};
        bool AdapterRetired{false};
        bool PeerRetired{false};
    };

    auto DrainShutdownPair(Prism::SharedIoTransport Adapter, Prism::SharedIoTransport Peer,
        ShutdownOutcome& Outcome)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Adapter->Close());
        EXPECT_TRUE(Peer->Close());
        const auto AdapterActivity = Adapter->Activity();
        const auto PeerActivity = Peer->Activity();
        AdapterActivity->Seal();
        PeerActivity->Seal();
        Outcome.AdapterRetired = (co_await AdapterActivity->Drain()).has_value();
        Outcome.PeerRetired = (co_await PeerActivity->Drain()).has_value();
        EXPECT_TRUE(AdapterActivity->IsRetired());
        EXPECT_TRUE(PeerActivity->IsRetired());
    }

    [[nodiscard]] auto RunRejectedShutdown(Net::io_context& Io)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto [PeerValue, InnerValue] = Prism::MakeMemoryPair(Io.get_executor());
        Prism::SharedIoTransport Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Inner = std::make_shared<Prism::MemStream>(std::move(InnerValue));
        auto Trace = std::make_shared<SubmissionFailureTrace>();
        const Net::any_io_executor Executor{RejectShutdownExecutor{&Io, Trace}};
        auto Provider = std::make_shared<MemoryStreamProvider>(Inner, Executor);
        auto Adapter = std::make_shared<Prism::Quic::StreamLink>(Executor, Provider);
        ShutdownSignal Done(Io.get_executor(), 1);
        ShutdownOutcome Outcome;
        bool Returned = false;
        Trace->Armed.store(true, std::memory_order_release);
        Adapter->WriteShutdown(Net::bind_executor(Io.get_executor(),
            [&Outcome, &Done, &Returned](Prism::IoResult Result)
            {
                ++Outcome.Calls;
                Outcome.Receipt = std::move(Result);
                Outcome.Async = Returned;
                (void)Done.try_send(boost::system::error_code{});
            }));
        Returned = true;
        co_await Done.async_receive(Net::use_awaitable);
        Trace->Armed.store(false, std::memory_order_release);
        Outcome.Rejections = Trace->Rejected.load(std::memory_order_acquire);
        Outcome.ProviderCallsBeforeRetry = Provider->ShutdownWriteCalls();
        Outcome.RetrySucceeded = (co_await Adapter->WriteShutdown()).has_value();
        Outcome.ProviderCallsAfterRetry = Provider->ShutdownWriteCalls();
        co_await DrainShutdownPair(Adapter, Peer, Outcome);
        co_return Outcome;
    }

    [[nodiscard]] auto RunHeldShutdown(Net::io_context& Io)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto [PeerValue, InnerValue] = Prism::MakeMemoryPair(Io.get_executor());
        Prism::SharedIoTransport Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Inner = std::make_shared<Prism::MemStream>(std::move(InnerValue));
        auto Provider = std::make_shared<HeldShutdownProvider>(Inner, Io.get_executor());
        auto Adapter = std::make_shared<Prism::Quic::StreamLink>(Io.get_executor(), Provider);
        ShutdownSignal Done(Io.get_executor(), 1);
        ShutdownOutcome Outcome;
        bool Returned = false;
        Adapter->WriteShutdown(Net::bind_executor(Io.get_executor(),
            [&Outcome, &Done, &Returned, Provider](Prism::IoResult Result)
            {
                ++Outcome.Calls;
                Outcome.Receipt = std::move(Result);
                Outcome.Async = Returned;
                Outcome.FinishedBeforeCallback = Provider->Finished;
                (void)Done.try_send(boost::system::error_code{});
            }));
        Returned = true;
        co_await Provider->Started.async_receive(Net::use_awaitable);
        Outcome.CallsBeforeRelease = Outcome.Calls;
        const auto Activity = std::dynamic_pointer_cast<Prism::Transport::Detail::IoActivity>(
            Adapter->Prism::IoTransport::Activity());
        Outcome.Pending = Activity && !Activity->IsIdle();
        (void)Provider->Release.try_send(boost::system::error_code{});
        co_await Done.async_receive(Net::use_awaitable);
        Outcome.ProviderCallsAfterRetry = Provider->ShutdownWriteCalls();
        co_await DrainShutdownPair(Adapter, Peer, Outcome);
        co_return Outcome;
    }

    [[nodiscard]] auto ReadUntilEof(const Prism::SharedIoTransport& Carrier)
        -> Net::awaitable<std::vector<std::byte>>
    {
        std::vector<std::byte> Payload;
        std::array<std::byte, RelayBufferSize> Buffer{};
        while (true)
        {
            const auto Part = co_await Carrier->ReadSome(Buffer);
            if (Part.Bytes > Buffer.size())
            {
                throw std::runtime_error("QUIC adapter relay peer returned oversized input");
            }
            Payload.insert(Payload.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
            if (Part.Failure.Code == Prism::Fault::Code::Eof)
            {
                co_return Payload;
            }
            if (Part.Failure.Failed() || Part.Bytes == 0U)
            {
                throw std::runtime_error("QUIC adapter relay peer ended before EOF");
            }
        }
    }

    [[nodiscard]] auto RunPeer(const Prism::SharedIoTransport& Upstream,
        const Prism::SharedIoTransport& Client)
        -> Net::awaitable<PeerResult>
    {
        PeerResult Result;
        Result.Request = co_await ReadUntilEof(Upstream);
        const std::array<std::byte, 6> Response{std::byte{0x72}, std::byte{0x65}, std::byte{0x73},
            std::byte{0x70}, std::byte{0x6F}, std::byte{0x6E}};
        const auto Write = co_await Upstream->WriteExact(Response);
        if (Write.Failure.Failed() || Write.Bytes != Response.size())
        {
            throw std::runtime_error("QUIC adapter relay response write failed");
        }
        const auto Shutdown = co_await Upstream->WriteShutdown();
        if (!Shutdown)
        {
            throw std::runtime_error("QUIC adapter relay response half-close failed");
        }
        Result.Response = co_await ReadUntilEof(Client);
        co_return Result;
    }

    [[nodiscard]] auto RunRelay(Net::any_io_executor Executor)
        -> Net::awaitable<RelayOutcome>
    {
        auto [ClientValue, InboundValue] = Prism::MakeMemoryPair(Executor);
        auto [OutboundValue, UpstreamValue] = Prism::MakeMemoryPair(Executor);
        Prism::SharedIoTransport Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
        Prism::SharedIoTransport InboundRaw = std::make_shared<Prism::MemStream>(std::move(InboundValue));
        Prism::SharedIoTransport Outbound = std::make_shared<Prism::MemStream>(std::move(OutboundValue));
        Prism::SharedIoTransport Upstream = std::make_shared<Prism::MemStream>(std::move(UpstreamValue));
        auto Provider = std::make_shared<MemoryStreamProvider>(InboundRaw);
        Prism::SharedIoTransport Inbound = std::make_shared<Prism::Quic::StreamLink>(Executor, Provider);
        const std::array<std::byte, 4> Request{std::byte{0x71}, std::byte{0x75}, std::byte{0x69},
            std::byte{0x63}};
        const auto RequestWrite = co_await Client->WriteExact(Request);
        if (RequestWrite.Failure.Failed() || RequestWrite.Bytes != Request.size())
        {
            throw std::runtime_error("QUIC adapter relay request write failed");
        }
        const auto RequestShutdown = co_await Client->WriteShutdown();
        if (!RequestShutdown)
        {
            throw std::runtime_error("QUIC adapter relay request half-close failed");
        }
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{RelayBufferSize, 2U});
        Prism::Network::Relay::Request Input{.Inbound = std::move(Inbound),
            .Outbound = std::move(Outbound),
            .BufferSize = RelayBufferSize,
            .Bytes = std::move(Bytes)};
        using Net::experimental::awaitable_operators::operator&&;
        auto [Relay, Peer] =
            co_await (Prism::Network::Relay::Run(std::move(Input)) && RunPeer(Upstream, Client));
        co_return RelayOutcome{std::move(Relay), std::move(Peer)};
    }

    [[nodiscard]] auto RunNativeAdapterFinRead(Net::any_io_executor Executor)
        -> Net::awaitable<AdapterReadOutcome>
    {
        auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Executor, 4U);
        State->Received.push_back({std::byte{0x66}, std::byte{0x69}, std::byte{0x6E}});
        State->PeerFin = true;
        State->Closed = true;
        State->NativeTerminal.store(true, std::memory_order_release);
        auto Provider = std::make_shared<Prism::Quic::Detail::NativeStream>(
            std::weak_ptr<Prism::Quic::Detail::QuicSession>{}, State);
        auto Adapter = std::make_shared<Prism::Quic::StreamLink>(Executor, Provider);
        AdapterReadOutcome Outcome;
        Outcome.Empty = co_await Adapter->ReadSome(std::span<std::byte>{});
        std::array<std::byte, 3> Buffered{};
        Outcome.Buffered = co_await Adapter->ReadSome(Buffered);
        std::copy(Buffered.begin(), Buffered.end(), Outcome.FirstBuffer.begin());
        std::array<std::byte, 1> TerminalBuffer{};
        Outcome.Terminal = co_await Adapter->ReadSome(TerminalBuffer);
        Outcome.Closed = Adapter->Close().has_value();
        const auto Activity = Adapter->Activity();
        Activity->Seal();
        const auto Drain = co_await Activity->Drain();
        Outcome.Retired = Drain.has_value();
        co_return Outcome;
    }

    [[nodiscard]] auto RunInitialTerminalCase(Net::any_io_executor Executor, Prism::Fault::Failure Terminal)
        -> Net::awaitable<InitialTerminalOutcome>
    {
        auto [PeerValue, InnerValue] = Prism::MakeMemoryPair(Executor);
        Prism::SharedIoTransport Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Inner = std::make_shared<Prism::MemStream>(std::move(InnerValue));
        auto Provider = std::make_shared<MemoryStreamProvider>(Inner);
        auto Adapter = std::make_shared<Prism::Quic::StreamLink>(Executor, Provider, Terminal);
        InitialTerminalOutcome Outcome;
        Outcome.EmptyRead = co_await Adapter->ReadSome(std::span<std::byte>{});
        std::array<std::byte, 1> Buffer{};
        Outcome.FirstRead = co_await Adapter->ReadSome(Buffer);
        Outcome.SecondRead = co_await Adapter->ReadSome(Buffer);
        const std::array<std::byte, 1> Payload{std::byte{0x61}};
        Outcome.Write = co_await Adapter->WriteSome(Payload);
        Outcome.Shutdown = (co_await Adapter->WriteShutdown()).has_value();
        Outcome.Closed = Adapter->Close().has_value();
        const auto Activity = Adapter->Activity();
        Activity->Seal();
        Outcome.Retired = (co_await Activity->Drain()).has_value();
        Outcome.ReadCalls = Provider->ReadCalls();
        Outcome.WriteCalls = Provider->WriteCalls();
        Outcome.ShutdownWriteCalls = Provider->ShutdownWriteCalls();
        (void)Peer;
        co_return Outcome;
    }

    template <class Result>
    auto RunCoro(Net::io_context& Io, Net::awaitable<Result> Operation)
        -> Result
    {
        std::optional<Result> Value;
        std::exception_ptr Failure;
        bool TimedOut = false;
        Net::steady_timer Deadline(Io);
        Deadline.expires_after(std::chrono::seconds{2});
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    TimedOut = true;
                    Io.stop();
                }
            });
        Net::co_spawn(Io, std::move(Operation),
            [&Value, &Failure, &Deadline](std::exception_ptr Error, Result Completed)
            {
                Failure = std::move(Error);
                if (!Failure)
                    Value.emplace(std::move(Completed));
                (void)Deadline.cancel();
            });
        Io.run();
        if (TimedOut)
            throw std::runtime_error("QUIC adapter relay timed out");
        if (Failure)
            std::rethrow_exception(Failure);
        if (!Value)
            throw std::runtime_error("QUIC adapter relay did not finish");
        return std::move(*Value);
    }

    [[nodiscard]] auto BytesEqual(const std::vector<std::byte>& Left, const std::span<const std::byte> Right)
        -> bool
    {
        return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
    }
} // namespace

TEST(QuicStreamAdapterHalfClose, FinReachesRelayAndPreservesReverseResponse)
{
    Net::io_context Io;
    const auto Outcome = RunCoro(Io, RunRelay(Io.get_executor()));
    ASSERT_TRUE(Outcome.Relay.Failure.Succeeded());
    EXPECT_EQ(Outcome.Relay.Total[0], 4U);
    EXPECT_EQ(Outcome.Relay.Total[1], 6U);
    const std::array<std::byte, 4> ExpectedRequest{std::byte{0x71}, std::byte{0x75}, std::byte{0x69},
        std::byte{0x63}};
    EXPECT_TRUE(BytesEqual(Outcome.Peer.Request, ExpectedRequest));
    const std::array<std::byte, 6> ExpectedResponse{std::byte{0x72}, std::byte{0x65}, std::byte{0x73},
        std::byte{0x70}, std::byte{0x6F}, std::byte{0x6E}};
    EXPECT_TRUE(BytesEqual(Outcome.Peer.Response, ExpectedResponse));
}

TEST(QuicStreamAdapterHalfClose, NativeFinMapsToEofAfterBufferedBytes)
{
    Net::io_context Io;
    const auto Outcome = RunCoro(Io, RunNativeAdapterFinRead(Io.get_executor()));
    EXPECT_EQ(Outcome.Empty.Bytes, 0U);
    EXPECT_FALSE(Outcome.Empty.Failure.Failed());
    EXPECT_EQ(Outcome.Buffered.Bytes, 3U);
    EXPECT_FALSE(Outcome.Buffered.Failure.Failed());
    EXPECT_EQ(Outcome.FirstBuffer[0], std::byte{0x66});
    EXPECT_EQ(Outcome.FirstBuffer[1], std::byte{0x69});
    EXPECT_EQ(Outcome.FirstBuffer[2], std::byte{0x6E});
    EXPECT_EQ(Outcome.Terminal.Bytes, 0U);
    EXPECT_EQ(Outcome.Terminal.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_TRUE(Outcome.Closed);
    EXPECT_TRUE(Outcome.Retired);
}

TEST(QuicStreamAdapterHalfClose, InitialEofIsStickyAndBypassesProviderRead)
{
    Net::io_context Io;
    const auto Outcome = RunCoro(Io,
        RunInitialTerminalCase(Io.get_executor(), Prism::Fault::Failure{Prism::Fault::Code::Eof}));
    EXPECT_EQ(Outcome.EmptyRead.Bytes, 0U);
    EXPECT_FALSE(Outcome.EmptyRead.Failure.Failed());
    EXPECT_EQ(Outcome.FirstRead.Bytes, 0U);
    EXPECT_EQ(Outcome.FirstRead.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Outcome.SecondRead.Bytes, 0U);
    EXPECT_EQ(Outcome.SecondRead.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Outcome.ReadCalls, 0U);
    EXPECT_EQ(Outcome.Write.Bytes, 1U);
    EXPECT_FALSE(Outcome.Write.Failure.Failed());
    EXPECT_EQ(Outcome.WriteCalls, 1U);
    EXPECT_TRUE(Outcome.Shutdown);
    EXPECT_EQ(Outcome.ShutdownWriteCalls, 1U);
    EXPECT_TRUE(Outcome.Closed);
    EXPECT_TRUE(Outcome.Retired);
}

TEST(QuicStreamAdapterHalfClose, InitialNativeFailureIsStickyAndBypassesProviderRead)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const auto Outcome =
        RunCoro(Io, RunInitialTerminalCase(Io.get_executor(), Prism::Fault::FromNative(Native)));
    EXPECT_EQ(Outcome.EmptyRead.Bytes, 0U);
    EXPECT_FALSE(Outcome.EmptyRead.Failure.Failed());
    EXPECT_EQ(Outcome.FirstRead.Bytes, 0U);
    EXPECT_EQ(Outcome.FirstRead.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Outcome.FirstRead.Failure.Native, Native);
    EXPECT_EQ(Outcome.SecondRead.Bytes, 0U);
    EXPECT_EQ(Outcome.SecondRead.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Outcome.SecondRead.Failure.Native, Native);
    EXPECT_EQ(Outcome.ReadCalls, 0U);
    EXPECT_EQ(Outcome.Write.Bytes, 1U);
    EXPECT_FALSE(Outcome.Write.Failure.Failed());
    EXPECT_EQ(Outcome.WriteCalls, 1U);
    EXPECT_TRUE(Outcome.Shutdown);
    EXPECT_EQ(Outcome.ShutdownWriteCalls, 1U);
    EXPECT_TRUE(Outcome.Closed);
    EXPECT_TRUE(Outcome.Retired);
}

TEST(QuicStreamAdapterHalfClose, RejectedSpawnCompletesOnceAndCanRetry)
{
    Net::io_context Io;
    const auto Outcome = RunCoro(Io, RunRejectedShutdown(Io));
    EXPECT_EQ(Outcome.Rejections, 1U);
    EXPECT_EQ(Outcome.Calls, 1U);
    EXPECT_TRUE(Outcome.Async);
    EXPECT_EQ(Outcome.Receipt.Bytes, 0U);
    EXPECT_EQ(Outcome.Receipt.Failure.Native, std::make_error_code(std::errc::permission_denied));
    EXPECT_EQ(Outcome.ProviderCallsBeforeRetry, 0U);
    EXPECT_TRUE(Outcome.RetrySucceeded);
    EXPECT_EQ(Outcome.ProviderCallsAfterRetry, 1U);
    EXPECT_TRUE(Outcome.AdapterRetired);
    EXPECT_TRUE(Outcome.PeerRetired);
}

TEST(QuicStreamAdapterHalfClose, HoldsReservationUntilProviderFinCompletes)
{
    Net::io_context Io;
    const auto Outcome = RunCoro(Io, RunHeldShutdown(Io));
    EXPECT_EQ(Outcome.CallsBeforeRelease, 0U);
    EXPECT_TRUE(Outcome.Pending);
    EXPECT_EQ(Outcome.Calls, 1U);
    EXPECT_TRUE(Outcome.Async);
    EXPECT_TRUE(Outcome.FinishedBeforeCallback);
    EXPECT_TRUE(Outcome.Receipt.Failure.Succeeded());
    EXPECT_EQ(Outcome.ProviderCallsAfterRetry, 1U);
    EXPECT_TRUE(Outcome.AdapterRetired);
    EXPECT_TRUE(Outcome.PeerRetired);
}
