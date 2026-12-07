/** @file StreamStop.cpp @brief StreamTx 保留显式取消终态。 */
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Pool/TrackedResource.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Stream/Handle.hpp>
#include <Prism/Protocols/Transport/Mux/StreamTransfer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Mux
{
    /** @brief 为测试访问流句柄待读状态。 */
    struct StreamHandleReadPendingTestAccess final
    {
        [[nodiscard]] static auto IsPending(const StreamHandle<>& Handle) noexcept
            -> bool
        {
            return Handle.ReadPending_;
        }

        [[nodiscard]] static auto CancelGeneration(const StreamHandle<>& Handle) noexcept
            -> std::uint64_t
        {
            return Handle.CancelGeneration_;
        }
    };
} // namespace Prism::Mux

namespace
{
    namespace Net = boost::asio;
    namespace Mux = Prism::Mux;

    /** @brief 为取消测试提供会话接口和任务状态。 */
    class CancellationSession final : public Mux::SessionBridge
    {
    public:
        explicit CancellationSession(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)),
              Tasks_(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor_))
        {
        }

        auto PushData(std::uint32_t, std::span<const std::uint8_t>)
            -> Net::awaitable<Prism::ProtocolEc> override
        {
            co_return Prism::ProtocolEc{};
        }

        auto SendFin(std::uint32_t)
            -> Net::awaitable<void> override
        {
            co_return;
        }

        auto SendRst(std::uint32_t)
            -> Net::awaitable<void> override
        {
            co_return;
        }

        auto RemoveStream(std::uint32_t)
            -> void override
        {
            Open_ = false;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Open_;
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Tasks() const noexcept
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry> override
        {
            return Tasks_;
        }

        auto OnStreamRxConsumed(std::uint32_t, std::size_t Bytes) noexcept
            -> void override
        {
            ConsumedBytes += Bytes;
        }

        std::size_t ConsumedBytes{0};

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        bool Open_{true};
    };

    /** @brief 追踪单调内存资源上游，观察流存活期间未归还的帧存储。 */
    struct RetainedArenaMemory final
    {
        template <typename Type>
        using Buffer = std::pmr::vector<Type>;
        using DynamicString = std::pmr::string;
        inline static Prism::Memory::TrackedResource Upstream{std::pmr::new_delete_resource()};
        std::pmr::monotonic_buffer_resource Resource{&Upstream};

        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return &Resource;
        }

        template <typename Type>
        [[nodiscard]] auto MakeBuffer(std::size_t Count)
            -> Buffer<Type>
        {
            Buffer<Type> Value(&Resource);
            Value.resize(Count);
            return Value;
        }

        template <typename Type>
        [[nodiscard]] auto MakeVector()
            -> Buffer<Type>
        {
            return Buffer<Type>(&Resource);
        }

        [[nodiscard]] auto MakeString(std::string_view Value)
            -> DynamicString
        {
            return DynamicString(Value, &Resource);
        }
    };

    /** @brief 保存读取完成结果、异常和通知。 */
    struct ReadObservation final
    {
        using DoneChannel = Net::experimental::channel<void(boost::system::error_code)>;

        explicit ReadObservation(Net::any_io_executor Executor)
            : Done(std::make_shared<DoneChannel>(std::move(Executor), 1U))
        {
        }

        std::shared_ptr<DoneChannel> Done;
        std::optional<Prism::IoResult> Result;
        std::exception_ptr Exception;
    };

    /** @brief 接收读取协程的结果和异常。 */
    struct ReadCompletion final
    {
        std::shared_ptr<ReadObservation> Observation;

        auto operator()(std::exception_ptr Exception, Prism::IoResult Result) const
            -> void
        {
            Observation->Exception = std::move(Exception);
            Observation->Result = Result;
            (void)Observation->Done->try_send(boost::system::error_code{});
        }
    };

    auto WaitForReadPending(const std::shared_ptr<Mux::StreamHandle<>>& Handle, Net::any_io_executor Executor)
        -> Net::awaitable<bool>
    {
        for (std::size_t Attempt = 0U; Attempt < 64U; ++Attempt)
        {
            if (Mux::StreamHandleReadPendingTestAccess::IsPending(*Handle))
            {
                co_return true;
            }
            co_await Net::post(Executor, Net::use_awaitable);
        }
        co_return Mux::StreamHandleReadPendingTestAccess::IsPending(*Handle);
    }

    auto WaitForCancelDispatch(const std::shared_ptr<Mux::StreamHandle<>>& Handle,
        Net::any_io_executor Executor, const std::uint64_t PreviousGeneration)
        -> Net::awaitable<bool>
    {
        for (std::size_t Attempt = 0U; Attempt < 64U; ++Attempt)
        {
            if (Mux::StreamHandleReadPendingTestAccess::CancelGeneration(*Handle) != PreviousGeneration)
            {
                co_return true;
            }
            co_await Net::post(Executor, Net::use_awaitable);
        }
        co_return Mux::StreamHandleReadPendingTestAccess::CancelGeneration(*Handle) != PreviousGeneration;
    }

    /**
     * @brief 等待读完成，超时后关闭句柄并等待完成回调。
     * @param Observation 借用的读完成观察状态，须保持有效至协程结束。
     * @param Handle 借用的流句柄 owner，须保持有效至协程结束。
     * @param Executor 驱动等待计时器的执行器。
     * @return 完成信号先到时返回 true；超时并等待回调后返回 false。
     */
    auto WaitForReadCompletion(const std::shared_ptr<ReadObservation>& Observation,
        const std::shared_ptr<Mux::StreamHandle<>>& Handle, Net::any_io_executor Executor)
        -> Net::awaitable<bool>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(Executor);
        Watchdog.expires_after(std::chrono::seconds(5));
        const auto Completion = co_await (
            Observation->Done->async_receive(Net::use_awaitable) || Watchdog.async_wait(Net::use_awaitable));
        if (Completion.index() == 0U)
        {
            co_return true;
        }
        Handle->CloseOnExecutor();
        boost::system::error_code DoneError;
        co_await Observation->Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
        co_return false;
    }

    auto RunExplicitCancel(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto StreamExecutor = Net::make_strand(Executor);
        co_await Net::dispatch(StreamExecutor, Net::use_awaitable);
        auto Session = std::make_shared<CancellationSession>(StreamExecutor);
        auto Handle = std::make_shared<Mux::StreamHandle<>>(Mux::StreamOptions{.Id = 1U}, Session);
        auto Stream = std::make_shared<Mux::StreamTx>(Handle);
        auto Observation = std::make_shared<ReadObservation>(StreamExecutor);
        std::array<std::byte, 8> Buffer{};
        Net::co_spawn(StreamExecutor, Stream->ReadSome(Buffer), ReadCompletion{Observation});
        const auto Pending = co_await WaitForReadPending(Handle, StreamExecutor);
        EXPECT_TRUE(Pending);

        if (Pending)
        {
            const auto Canceled = Stream->Cancel();
            EXPECT_TRUE(Canceled);
        }
        else
        {
            Handle->CloseOnExecutor();
        }
        const auto Completed = co_await WaitForReadCompletion(Observation, Handle, StreamExecutor);
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(Observation->Exception);
        EXPECT_TRUE(Observation->Result.has_value());
        if (Observation->Result)
        {
            EXPECT_EQ(Observation->Result->Bytes, 0U);
            EXPECT_EQ(Observation->Result->Failure.Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_TRUE(Stream->IsOpen());

        Handle->SetPeerEof();
        const auto PeerEof = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(PeerEof.Bytes, 0U);
        EXPECT_EQ(PeerEof.Failure.Code, Prism::Fault::Code::Eof);

        const auto Closed = Stream->Close();
        EXPECT_TRUE(Closed);
        const auto ActivityDrained = co_await Stream->Activity()->Drain();
        EXPECT_TRUE(ActivityDrained);
        const auto StreamDrained = co_await Stream->DrainTerminations();
        EXPECT_TRUE(StreamDrained);
        const auto TasksDrained = co_await Session->Tasks()->Drain();
        EXPECT_TRUE(TasksDrained);
        EXPECT_EQ(Session->Tasks()->Stats().Active, 0U);
    }

    auto RunCancelWithoutPendingRead(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto StreamExecutor = Net::make_strand(Executor);
        co_await Net::dispatch(StreamExecutor, Net::use_awaitable);
        auto Session = std::make_shared<CancellationSession>(StreamExecutor);
        auto Handle = std::make_shared<Mux::StreamHandle<>>(Mux::StreamOptions{.Id = 2U}, Session);
        auto Stream = std::make_shared<Mux::StreamTx>(Handle);
        const std::array<std::uint8_t, 3> Payload{0x31U, 0x32U, 0x33U};
        std::array<std::byte, 3> Buffer{};

        const auto CancelGeneration = Mux::StreamHandleReadPendingTestAccess::CancelGeneration(*Handle);
        const auto Cancelled = Stream->Cancel();
        EXPECT_TRUE(Cancelled);
        const auto CancelDispatched =
            co_await WaitForCancelDispatch(Handle, StreamExecutor, CancelGeneration);
        EXPECT_TRUE(CancelDispatched);
        EXPECT_FALSE(Mux::StreamHandleReadPendingTestAccess::IsPending(*Handle));
        EXPECT_TRUE(Handle->PushRx(Payload));

        const auto Read = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        for (std::size_t Index = 0U; Index < Payload.size(); ++Index)
        {
            EXPECT_EQ(Buffer[Index], static_cast<std::byte>(Payload[Index]));
        }
        EXPECT_EQ(Handle->QueuedRxBytes(), 0U);

        Handle->SetPeerEof();
        const auto PeerEof = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(PeerEof.Bytes, 0U);
        EXPECT_EQ(PeerEof.Failure.Code, Prism::Fault::Code::Eof);
        const auto RepeatedPeerEof = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(RepeatedPeerEof.Bytes, 0U);
        EXPECT_EQ(RepeatedPeerEof.Failure.Code, Prism::Fault::Code::Eof);

        const auto Closed = Stream->Close();
        EXPECT_TRUE(Closed);
        const auto ActivityDrained = co_await Stream->Activity()->Drain();
        EXPECT_TRUE(ActivityDrained);
        const auto StreamDrained = co_await Stream->DrainTerminations();
        EXPECT_TRUE(StreamDrained);
        const auto TasksDrained = co_await Session->Tasks()->Drain();
        EXPECT_TRUE(TasksDrained);
        EXPECT_EQ(Session->Tasks()->Stats().Active, 0U);
    }

    auto RunCancelPreservesConcurrentPeerFailure(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto StreamExecutor = Net::make_strand(Executor);
        co_await Net::dispatch(StreamExecutor, Net::use_awaitable);
        auto Session = std::make_shared<CancellationSession>(StreamExecutor);
        auto Handle = std::make_shared<Mux::StreamHandle<>>(Mux::StreamOptions{.Id = 3U}, Session);
        auto Stream = std::make_shared<Mux::StreamTx>(Handle);
        auto Observation = std::make_shared<ReadObservation>(StreamExecutor);
        std::array<std::byte, 8> Buffer{};
        Net::co_spawn(StreamExecutor, Stream->ReadSome(Buffer), ReadCompletion{Observation});

        const auto Pending = co_await WaitForReadPending(Handle, StreamExecutor);
        EXPECT_TRUE(Pending);
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const auto PeerFailure = Prism::Fault::FromNative(Native);
        if (Pending)
        {
            Handle->SetPeerFailure(PeerFailure);
            Handle->Cancel();
        }
        else
        {
            Handle->CloseOnExecutor();
        }

        const auto Completed = co_await WaitForReadCompletion(Observation, Handle, StreamExecutor);
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(Observation->Exception);
        EXPECT_TRUE(Observation->Result.has_value());
        if (Observation->Result)
        {
            EXPECT_EQ(Observation->Result->Bytes, 0U);
            EXPECT_EQ(Observation->Result->Failure.Code, PeerFailure.Code);
            EXPECT_EQ(Observation->Result->Failure.Native, Native);
        }

        const auto RepeatedFailure = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(RepeatedFailure.Bytes, 0U);
        EXPECT_EQ(RepeatedFailure.Failure.Code, PeerFailure.Code);
        EXPECT_EQ(RepeatedFailure.Failure.Native, Native);

        const auto Closed = Stream->Close();
        EXPECT_TRUE(Closed);
        const auto ActivityDrained = co_await Stream->Activity()->Drain();
        EXPECT_TRUE(ActivityDrained);
        const auto StreamDrained = co_await Stream->DrainTerminations();
        EXPECT_TRUE(StreamDrained);
        const auto TasksDrained = co_await Session->Tasks()->Drain();
        EXPECT_TRUE(TasksDrained);
        EXPECT_EQ(Session->Tasks()->Stats().Active, 0U);
    }

    auto RunPendingCancelPreservesQueuedPayload(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto StreamExecutor = Net::make_strand(Executor);
        co_await Net::dispatch(StreamExecutor, Net::use_awaitable);
        auto Session = std::make_shared<CancellationSession>(StreamExecutor);
        auto Handle = std::make_shared<Mux::StreamHandle<>>(Mux::StreamOptions{.Id = 5U}, Session);
        auto Stream = std::make_shared<Mux::StreamTx>(Handle);
        auto Observation = std::make_shared<ReadObservation>(StreamExecutor);
        const std::array<std::uint8_t, 4> Payload{0x51U, 0x52U, 0x53U, 0x54U};
        std::array<std::byte, 8> ReadBuffer{};
        std::array<std::byte, 4> PayloadBuffer{};
        Net::co_spawn(StreamExecutor, Stream->ReadSome(ReadBuffer), ReadCompletion{Observation});

        const auto Pending = co_await WaitForReadPending(Handle, StreamExecutor);
        EXPECT_TRUE(Pending);
        if (Pending)
        {
            EXPECT_TRUE(Handle->PushRx(Payload));
            Handle->Cancel();
        }
        else
        {
            Handle->CloseOnExecutor();
        }
        const auto ReadCompleted = co_await WaitForReadCompletion(Observation, Handle, StreamExecutor);
        EXPECT_TRUE(ReadCompleted);
        EXPECT_FALSE(Observation->Exception);
        EXPECT_TRUE(Observation->Result.has_value());
        if (Observation->Result)
        {
            EXPECT_EQ(Observation->Result->Bytes, 0U);
            EXPECT_EQ(Observation->Result->Failure.Code, Prism::Fault::Code::Canceled);
        }
        std::size_t ExpectedQueuedBytes = 0U;
        if (Pending)
        {
            ExpectedQueuedBytes = Payload.size();
        }
        EXPECT_EQ(Handle->QueuedRxBytes(), ExpectedQueuedBytes);

        if (Pending && Observation->Result && Stream->IsOpen())
        {
            const auto Read = co_await Stream->ReadSome(PayloadBuffer);
            EXPECT_EQ(Read.Bytes, Payload.size());
            EXPECT_TRUE(Read.Failure.Succeeded());
            for (std::size_t Index = 0U; Index < Payload.size(); ++Index)
            {
                EXPECT_EQ(PayloadBuffer[Index], static_cast<std::byte>(Payload[Index]));
            }
            EXPECT_EQ(Handle->QueuedRxBytes(), 0U);

            const auto Native = std::make_error_code(std::errc::connection_reset);
            const auto PeerFailure = Prism::Fault::FromNative(Native);
            Handle->SetPeerFailure(PeerFailure);
            const auto Terminal = co_await Stream->ReadSome(PayloadBuffer);
            EXPECT_EQ(Terminal.Bytes, 0U);
            EXPECT_EQ(Terminal.Failure.Code, PeerFailure.Code);
            EXPECT_EQ(Terminal.Failure.Native, Native);
            const auto RepeatedTerminal = co_await Stream->ReadSome(PayloadBuffer);
            EXPECT_EQ(RepeatedTerminal.Bytes, 0U);
            EXPECT_EQ(RepeatedTerminal.Failure.Code, PeerFailure.Code);
            EXPECT_EQ(RepeatedTerminal.Failure.Native, Native);
        }

        const auto Closed = Stream->Close();
        EXPECT_TRUE(Closed);
        const auto ActivityDrained = co_await Stream->Activity()->Drain();
        EXPECT_TRUE(ActivityDrained);
        const auto StreamDrained = co_await Stream->DrainTerminations();
        EXPECT_TRUE(StreamDrained);
        const auto TasksDrained = co_await Session->Tasks()->Drain();
        EXPECT_TRUE(TasksDrained);
        EXPECT_EQ(Session->Tasks()->Stats().Active, 0U);
    }

    auto RunRepeatedFrameConsumption(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Session = std::make_shared<CancellationSession>(Executor);
        auto Handle = std::make_shared<Mux::StreamHandle<RetainedArenaMemory>>(
            Mux::StreamOptions{.Id = 6U, .MaxRxBytes = 16384U}, Session);
        std::array<std::uint8_t, 16384> Source{}, Output{};
        for (std::size_t Index = 0; Index < Source.size(); ++Index)
            Source[Index] = static_cast<std::uint8_t>(Index % 251U);
        for (std::size_t Round = 0; Round < 128U; ++Round)
        {
            const auto Accepted = Handle->PushRx(Source);
            EXPECT_TRUE(Accepted);
            if (!Accepted)
                break;
            const auto First = co_await Handle->ReadSome(std::span(Output).first(4096U));
            EXPECT_EQ(First, 4096U);
            if (First != 4096U)
                break;
            const auto Second = co_await Handle->ReadSome(std::span(Output).subspan(First));
            EXPECT_EQ(First + Second, Source.size());
            EXPECT_TRUE(Output == Source);
            EXPECT_EQ(Handle->QueuedRxBytes(), 0U);
            if (First + Second != Source.size())
                break;
        }
        EXPECT_EQ(RetainedArenaMemory::Upstream.Snapshot().CurrentBytes, 0U);
        co_await Handle->Close();
        const auto Drained = co_await Session->Tasks()->Drain();
        EXPECT_TRUE(Drained);
    }

    auto RunQueuedFrameConsumption(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Session = std::make_shared<CancellationSession>(Executor);
        auto Handle =
            std::make_shared<Mux::StreamHandle<>>(Mux::StreamOptions{.Id = 8U, .MaxRxBytes = 16U}, Session);
        const std::array<std::uint8_t, 1> First{1U}, Second{2U};
        const std::array<std::uint8_t, 2> Third{3U, 4U};
        EXPECT_TRUE(Handle->PushRx(First));
        EXPECT_TRUE(Handle->PushRx(Second));
        EXPECT_TRUE(Handle->PushRx(Third));
        Handle->SetPeerEof();
        std::array<std::uint8_t, 4> Output{};
        const auto FirstRead = co_await Handle->ReadSome(std::span(Output).first(3));
        EXPECT_EQ(FirstRead, 3U);
        EXPECT_EQ(Session->ConsumedBytes, 3U);
        EXPECT_EQ(Handle->QueuedRxBytes(), 1U);
        const auto SecondRead = co_await Handle->ReadSome(std::span(Output).last(1));
        EXPECT_EQ(SecondRead, 1U);
        EXPECT_EQ(Output, (std::array<std::uint8_t, 4>{1U, 2U, 3U, 4U}));
        EXPECT_EQ(Session->ConsumedBytes, 4U);
        EXPECT_EQ(Handle->QueuedRxBytes(), 0U);
        EXPECT_EQ(co_await Handle->ReadSome(Output), 0U);
        co_await Handle->Close();
        EXPECT_TRUE(co_await Session->Tasks()->Drain());
    }

    auto RunCancellationScenario(Net::io_context& Io)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunExplicitCancel(Io.get_executor()),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }
} // namespace

TEST(MuxStreamCancellation, ExplicitCancelReturnsCanceledAndPreservesPeerEof)
{
    Net::io_context Io;
    RunCancellationScenario(Io);
}

TEST(MuxStreamCancellation, ConsumedFramesDoNotAccumulateInSessionArena)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunRepeatedFrameConsumption(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}

TEST(MuxStreamCancellation, CombinesQueuedFramesAndReturnsConsumedCredit)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunQueuedFrameConsumption(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}

TEST(MuxStreamCancellation, CancelWithoutPendingReadPreservesQueuedPeerData)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunCancelWithoutPendingRead(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}

TEST(MuxStreamCancellation, PendingCancelPreservesConcurrentPeerFailure)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunCancelPreservesConcurrentPeerFailure(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}

TEST(MuxStreamCancellation, PendingCancelPreservesQueuedPayloadBeforePeerFailure)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunPendingCancelPreservesQueuedPayload(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}
