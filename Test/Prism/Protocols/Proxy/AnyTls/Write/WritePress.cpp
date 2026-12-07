/** @file WritePress.cpp @brief 有界批次、在途写与真实冲刷回执。 */
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/StreamIo.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Any = Prism::Anytls;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 按测试门控暂挂写入的载体。 */
    class HeldCarrier final : public Prism::IoTransport
    {
    public:
        explicit HeldCarrier(Net::any_io_executor Executor) : IoTransport(Executor), Started(Executor, 1)
        {
        }

        auto ResumeWrites()
            -> void
        {
            Hold_ = false;
            Bytes.insert(Bytes.end(), PendingBytes_.begin(), PendingBytes_.end());
            const auto Count = PendingBytes_.size();
            PendingBytes_.clear();
            PostResult(Executor(), std::move(Pending_), {Count, {}});
        }

        auto ReleaseFailure()
            -> void
        {
            Hold_ = false;
            PendingBytes_.clear();
            PostResult(Executor(), std::move(Pending_),
                {0, {Prism::Fault::Code::IoError, std::make_error_code(std::errc::broken_pipe)}});
        }

        Signal Started;
        std::vector<std::byte> Bytes;

    private:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Hold_)
            {
                PendingBytes_.assign(Buffer.begin(), Buffer.end());
                Pending_ = std::move(Handler);
                (void)Started.try_send(boost::system::error_code{});
                return;
            }
            Bytes.insert(Bytes.end(), Buffer.begin(), Buffer.end());
            PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        bool Hold_{true};
        Completion Pending_;
        std::vector<std::byte> PendingBytes_;
    };

    /** @brief 记录写入背压场景的异步结果。 */
    struct State final
    {
        explicit State(Net::any_io_executor Ex) : Done(Ex, 4)
        {
        }

        Signal Done;
        std::optional<Any::Detail::WriteResult> Fifth;
        std::optional<Any::Detail::WriteResult> Fin;
        std::optional<std::expected<void, Prism::Fault::Failure>> Flush;
        std::optional<std::expected<void, Prism::Fault::Failure>> SecondFlush;
        std::exception_ptr Failure;
    };

    auto ExerciseBackpressure(std::shared_ptr<HeldCarrier> Carrier,
        std::shared_ptr<Any::Detail::FrameWrite> Writer,
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks)
        -> Net::awaitable<void>
    {
        const std::vector<std::byte> Payload(65535U, std::byte{0x4a});
        const Any::FrameView Frame{Any::Command::Push, 1U, Payload};
        EXPECT_EQ((co_await Writer->QueueView(Frame)).PayloadBytes, Payload.size());
        co_await Carrier->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 3U; ++Index)
            EXPECT_EQ((co_await Writer->QueueView(Frame)).PayloadBytes, Payload.size());
        auto Result = std::make_shared<State>(Tasks->Executor());
        Net::co_spawn(Tasks->Executor(), Writer->QueueView(Frame),
            [Result](std::exception_ptr Error, Any::Detail::WriteResult Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Fifth = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Flush(),
            [Result](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Flush = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Send({Any::Command::Fin, 2U}),
            [Result](std::exception_ptr Error, Any::Detail::WriteResult Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Fin = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Tasks->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Result->Fifth);
        EXPECT_FALSE(Result->Flush);
        EXPECT_FALSE(Result->Fin);
        Carrier->ResumeWrites();
        for (std::size_t Index = 0; Index < 3U; ++Index)
            co_await Result->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Result->Failure);
        EXPECT_TRUE(Result->Fifth);
        if (Result->Fifth)
            EXPECT_EQ(Result->Fifth->PayloadBytes, Payload.size());
        EXPECT_TRUE(Result->Flush);
        if (Result->Flush)
            EXPECT_TRUE(*Result->Flush);
        EXPECT_TRUE(Result->Fin);
        if (Result->Fin)
            EXPECT_FALSE(Result->Fin->Failure.Failed());
        EXPECT_TRUE(co_await Writer->Flush());
        EXPECT_EQ(Carrier->Bytes.size(), 5U * (Payload.size() + 7U) + 7U);
        EXPECT_TRUE(Writer->Close());
        EXPECT_TRUE(co_await Tasks->Drain());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, InflightAndQueuedFramesShareBudgetAndFinWaitsForDelivery)
    {
        Net::io_context Io;
        auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        auto Carrier = std::make_shared<HeldCarrier>(Tasks->Executor());
        auto Writer = std::make_shared<Any::Detail::FrameWrite>(Carrier, Tasks);
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseBackpressure(Carrier, Writer, Tasks),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    auto RunFailure(std::shared_ptr<HeldCarrier> Carrier, std::shared_ptr<Any::Detail::FrameWrite> Writer,
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks)
        -> Net::awaitable<void>
    {
        const std::vector<std::byte> Payload(65535U, std::byte{0x4a});
        const Any::FrameView Frame{Any::Command::Push, 1U, Payload};
        EXPECT_EQ((co_await Writer->QueueView(Frame)).PayloadBytes, Payload.size());
        co_await Carrier->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 3U; ++Index)
            EXPECT_EQ((co_await Writer->QueueView(Frame)).PayloadBytes, Payload.size());
        auto Result = std::make_shared<State>(Tasks->Executor());
        Net::co_spawn(Tasks->Executor(), Writer->QueueView(Frame),
            [Result](std::exception_ptr Error, Any::Detail::WriteResult Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Fifth = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Flush(),
            [Result](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Flush = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Flush(),
            [Result](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->SecondFlush = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Send({Any::Command::Fin, 2U}),
            [Result](std::exception_ptr Error, Any::Detail::WriteResult Value)
            {
                if (Error)
                    Result->Failure = Error;
                Result->Fin = Value;
                (void)Result->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Tasks->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Result->Fifth);
        EXPECT_FALSE(Result->Flush);
        EXPECT_FALSE(Result->SecondFlush);
        EXPECT_FALSE(Result->Fin);
        Carrier->ReleaseFailure();
        for (std::size_t Index = 0; Index < 4U; ++Index)
            co_await Result->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Result->Failure);
        const auto Native = std::make_error_code(std::errc::broken_pipe);
        EXPECT_TRUE(Result->Fifth);
        if (Result->Fifth)
            EXPECT_EQ(Result->Fifth->Failure.Native, Native);
        EXPECT_TRUE(Result->Fin);
        if (Result->Fin)
            EXPECT_EQ(Result->Fin->Failure.Native, Native);
        EXPECT_TRUE(Result->Flush);
        if (Result->Flush)
        {
            EXPECT_FALSE(*Result->Flush);
            if (!*Result->Flush)
                EXPECT_EQ(Result->Flush->error().Native, Native);
        }
        EXPECT_TRUE(Result->SecondFlush);
        if (Result->SecondFlush)
        {
            EXPECT_FALSE(*Result->SecondFlush);
            if (!*Result->SecondFlush)
                EXPECT_EQ(Result->SecondFlush->error().Native, Native);
        }
        EXPECT_FALSE(Writer->Close());
        EXPECT_TRUE(co_await Tasks->Drain());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, FailedInflightWriteCompletesAllCapacityAndDeliveryWaiters)
    {
        Net::io_context Io;
        auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        auto Carrier = std::make_shared<HeldCarrier>(Tasks->Executor());
        auto Writer = std::make_shared<Any::Detail::FrameWrite>(Carrier, Tasks);
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunFailure(Carrier, Writer, Tasks),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    /** @brief 持有预编码写入场景的任务和结果。 */
    struct PreencodedState final
    {
        std::shared_ptr<HeldCarrier> Carrier;
        std::shared_ptr<Any::Detail::FrameWrite> Writer;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::vector<Net::awaitable<Any::Detail::WriteResult>> Pending;
        std::optional<Net::awaitable<Any::Detail::WriteResult>> Rejected;
    };

    auto RunPreencoded(std::shared_ptr<PreencodedState> State)
        -> Net::awaitable<void>
    {
        const auto Rejected = co_await std::move(*State->Rejected);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        State->Rejected.reset();
        State->Pending.clear();
        const std::vector<std::byte> Payload(65535U, std::byte{0x4a});
        const auto Accepted = co_await State->Writer->QueueView({Any::Command::Push, 1U, Payload});
        EXPECT_EQ(Accepted.PayloadBytes, Payload.size());
        co_await State->Carrier->Started.async_receive(Net::use_awaitable);
        State->Carrier->ResumeWrites();
        EXPECT_TRUE(co_await State->Writer->Flush());
        EXPECT_TRUE(State->Writer->Close());
        EXPECT_TRUE(co_await State->Tasks->Drain());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, PendingPreencodedBuffersReserveAndReturnTheSameBudget)
    {
        Net::io_context Io;
        auto State = std::make_shared<PreencodedState>();
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Carrier = std::make_shared<HeldCarrier>(State->Tasks->Executor());
        State->Writer = std::make_shared<Any::Detail::FrameWrite>(State->Carrier, State->Tasks);
        const std::vector<std::byte> Payload(65535U, std::byte{0x4a});
        const Any::FrameView Frame{Any::Command::Push, 1U, Payload};
        for (std::size_t Index = 0; Index < 4U; ++Index)
            State->Pending.push_back(State->Writer->SendView(Frame));
        State->Rejected.emplace(State->Writer->SendView(Frame));
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunPreencoded(State),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    /** @brief 记录结束帧写入场景的异步结果。 */
    struct FinState final
    {
        using Result = std::expected<void, Prism::Fault::Failure>;
        using ResultSignal = Net::experimental::channel<void(boost::system::error_code, Result)>;

        explicit FinState(Net::any_io_executor Executor) : Done(Executor, 2)
        {
        }

        ResultSignal Done;
        std::shared_ptr<HeldCarrier> Carrier;
        std::shared_ptr<Any::Detail::State> Root;
        std::shared_ptr<Any::Detail::StreamIo> Transport;
        std::exception_ptr Failure;
    };

    auto RunConcurrentFin(const std::shared_ptr<FinState>& Value)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            Net::co_spawn(Value->Root->Executor, Value->Transport->WriteShutdown(),
                [Value](std::exception_ptr Error, FinState::Result Result)
                {
                    if (Error)
                        Value->Failure = Error;
                    (void)Value->Done.try_send(boost::system::error_code{}, std::move(Result));
                });
        }
        co_await Value->Carrier->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Value->Root->Executor, Net::use_awaitable);
        EXPECT_FALSE(Value->Done.ready());
        Value->Carrier->ResumeWrites();
        EXPECT_TRUE(co_await Value->Done.async_receive(Net::use_awaitable));
        EXPECT_TRUE(co_await Value->Done.async_receive(Net::use_awaitable));
        EXPECT_FALSE(Value->Failure);
        EXPECT_EQ(Value->Carrier->Bytes.size(), 7U);
        EXPECT_TRUE(Value->Transport->Close());
        EXPECT_TRUE(co_await Value->Transport->Activity()->Drain());
        EXPECT_TRUE(Value->Root->Writer->Close());
        EXPECT_TRUE(co_await Value->Root->Writes->Drain());
        EXPECT_TRUE(Value->Root->Connection->Close());
        EXPECT_TRUE(co_await Value->Root->Connection->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, ConcurrentStreamShutdownWaitsForTheSameDeliveredFin)
    {
        Net::io_context Io;
        auto Value = std::make_shared<FinState>(Io.get_executor());
        Value->Carrier = std::make_shared<HeldCarrier>(Io.get_executor());
        auto Connection = std::make_shared<Any::Conn<>>(Value->Carrier, "test");
        Prism::Contract::StreamServices Services;
        Services.Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{});
        Value->Root = std::make_shared<Any::Detail::State>(Connection, std::move(Services), nullptr);
        Value->Root->Writer = std::make_shared<Any::Detail::FrameWrite>(Value->Carrier, Value->Root->Writes);
        auto Child = std::make_shared<Any::Detail::StreamState>(Value->Root->Executor,
            Value->Root->Children->CreateChild());
        Child->Id = 1U;
        Value->Transport =
            std::make_shared<Any::Detail::StreamIo>(Any::Detail::StreamIo::Input{Value->Root, Child, {}});
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunConcurrentFin(Value),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    /** @brief 在发布任务身份时注入启动异常。 */
    class FailingStartObserver final : public Prism::Lifecycle::TaskIdentityObserver
    {
    public:
        auto PublishIdentity(const Prism::Lifecycle::TaskIdentity&)
            -> void override
        {
            throw std::runtime_error("injected task startup failure");
        }
    };

    /** @brief 记录写入任务启动失败场景的结果。 */
    struct StartFailureState final
    {
        explicit StartFailureState(Net::any_io_executor Executor) : Done(Executor, 2)
        {
        }

        Signal Done;
        std::optional<std::expected<void, Prism::Fault::Failure>> Flush;
        std::optional<Any::Detail::WriteResult> Fin;
        std::exception_ptr Exception;
    };

    auto RunStartFailure(std::shared_ptr<Any::Detail::FrameWrite> Writer,
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks, std::shared_ptr<HeldCarrier> Carrier)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Payload{std::byte{1}};
        const auto Accepted = co_await Writer->QueueWindow({Any::Command::Push, 1U, Payload}, false);
        EXPECT_EQ(Accepted.PayloadBytes, 1U);
        auto State = std::make_shared<StartFailureState>(Tasks->Executor());
        Net::co_spawn(Tasks->Executor(), Writer->Flush(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                if (Error)
                    State->Exception = Error;
                State->Flush = Result;
                (void)State->Done.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Tasks->Executor(), Writer->Send({Any::Command::Fin, 1U}),
            [State](std::exception_ptr Error, Any::Detail::WriteResult Result)
            {
                if (Error)
                    State->Exception = Error;
                State->Fin = Result;
                (void)State->Done.try_send(boost::system::error_code{});
            });
        co_await State->Done.async_receive(Net::use_awaitable);
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->Flush);
        if (State->Flush)
            EXPECT_FALSE(*State->Flush);
        EXPECT_TRUE(State->Fin);
        if (State->Fin)
            EXPECT_EQ(State->Fin->Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Tasks->IsDrainBlocked());
        EXPECT_FALSE(Writer->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, AcceptedTaskStartupFailureWakesFlushAndFinWithoutFalseRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Context->Io.get_executor());
        auto Carrier = std::make_shared<HeldCarrier>(Tasks->Executor());
        auto Writer = std::make_shared<Any::Detail::FrameWrite>(Carrier, Tasks,
            std::make_shared<FailingStartObserver>());
        std::exception_ptr Exception;
        Net::co_spawn(Tasks->Executor(), RunStartFailure(Writer, Tasks, Carrier),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Context->Io.run();
        EXPECT_FALSE(Exception);
        Context->Io.restart();
        Storage->Retry();
        Context->Io.run();
        Storage->Collect();
    }

    /** @brief 持有结束帧并发场景的会话与同步状态。 */
    struct FinRaceState final
    {
        explicit FinRaceState(Net::any_io_executor Executor) : Done(Executor, 2)
        {
        }

        Signal Done;
        std::shared_ptr<HeldCarrier> Carrier;
        std::shared_ptr<Any::Detail::State> Root;
        std::shared_ptr<Any::Detail::StreamState> Child;
        std::shared_ptr<Any::Detail::StreamIo> Transport;
        std::optional<Prism::IoResult> Write;
        std::optional<Prism::Transport::ByteStream::ControlResult> Fin;
        std::exception_ptr Exception;
    };

    auto RunFinDuringCapacityWait(const std::shared_ptr<FinRaceState>& Value)
        -> Net::awaitable<void>
    {
        const std::vector<std::byte> Full(65535U, std::byte{0x4a});
        const Any::FrameView Frame{Any::Command::Push, 2U, Full};
        EXPECT_EQ((co_await Value->Root->Writer->QueueView(Frame)).PayloadBytes, Full.size());
        co_await Value->Carrier->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 3U; ++Index)
            EXPECT_EQ((co_await Value->Root->Writer->QueueView(Frame)).PayloadBytes, Full.size());
        auto Relay = Value->Transport->AcquireRelayStream();
        const std::array<std::byte, 64> Pending{};
        Net::co_spawn(Value->Root->Executor, Relay->WriteSome(Pending),
            [Value](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error)
                    Value->Exception = Error;
                Value->Write = Result;
                (void)Value->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Value->Root->Writes->Executor(), Net::use_awaitable);
        co_await Net::post(Value->Root->Writes->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Value->Write);
        Net::co_spawn(Value->Root->Executor, Relay->ShutdownWrite(),
            [Value](std::exception_ptr Error, Prism::Transport::ByteStream::ControlResult Result)
            {
                if (Error)
                    Value->Exception = Error;
                Value->Fin = std::move(Result);
                (void)Value->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Value->Root->Executor, Net::use_awaitable);
        co_await Net::post(Value->Root->Executor, Net::use_awaitable);
        EXPECT_TRUE(Value->Child->FinSent);
        EXPECT_FALSE(Value->Write);
        EXPECT_FALSE(Value->Fin);
        Value->Carrier->ResumeWrites();
        co_await Value->Done.async_receive(Net::use_awaitable);
        co_await Value->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Value->Exception);
        EXPECT_TRUE(Value->Write);
        if (Value->Write)
        {
            EXPECT_EQ(Value->Write->Bytes, 0U);
            EXPECT_EQ(Value->Write->Failure.Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_TRUE(Value->Fin);
        if (Value->Fin)
            EXPECT_TRUE(*Value->Fin);
        EXPECT_FALSE(Value->Root->Stopping.load());
        const auto ExpectedFin = Any::Encode({Any::Command::Fin, 1U});
        EXPECT_EQ(Value->Carrier->Bytes.size(), 4U * (Full.size() + 7U) + ExpectedFin.size());
        if (Value->Carrier->Bytes.size() >= ExpectedFin.size())
        {
            const std::vector<std::byte> Tail(Value->Carrier->Bytes.end() - ExpectedFin.size(),
                Value->Carrier->Bytes.end());
            EXPECT_EQ(Tail, ExpectedFin);
        }
        Relay.reset();
        EXPECT_TRUE(Value->Transport->Close());
        EXPECT_TRUE(co_await Value->Transport->Activity()->Drain());
        EXPECT_TRUE(Value->Root->Writer->Close());
        EXPECT_TRUE(co_await Value->Root->Writes->Drain());
        EXPECT_TRUE(Value->Root->Connection->Close());
        EXPECT_TRUE(co_await Value->Root->Connection->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Carrier->Activity()->Drain());
    }

    TEST(AnytlsWriter, FinDuringCapacityWaitRejectsPushWithoutStoppingOtherStreams)
    {
        Net::io_context Io;
        auto Value = std::make_shared<FinRaceState>(Io.get_executor());
        Value->Carrier = std::make_shared<HeldCarrier>(Io.get_executor());
        auto Connection = std::make_shared<Any::Conn<>>(Value->Carrier, "test");
        Prism::Contract::StreamServices Services;
        Services.Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{});
        Value->Root = std::make_shared<Any::Detail::State>(Connection, std::move(Services), nullptr);
        Value->Root->Writer = std::make_shared<Any::Detail::FrameWrite>(Value->Carrier, Value->Root->Writes);
        Value->Child = std::make_shared<Any::Detail::StreamState>(Value->Root->Executor,
            Value->Root->Children->CreateChild());
        Value->Child->Id = 1U;
        Value->Transport = std::make_shared<Any::Detail::StreamIo>(
            Any::Detail::StreamIo::Input{Value->Root, Value->Child, {}});
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunFinDuringCapacityWait(Value),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }
} // namespace
