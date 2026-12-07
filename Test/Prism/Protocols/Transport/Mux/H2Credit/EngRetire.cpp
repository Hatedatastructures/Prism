/** @file EngRetire.cpp @brief 验证 H2 close 取消仅在完整物理退休后归一化。 */
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 按预设结果执行排空的测试载体活动。 */
    class ScriptedDrainActivity final : public Prism::Contract::TransportAction
    {
    public:
        ScriptedDrainActivity(Net::any_io_executor ExecutorValue, Prism::Fault::Failure DrainFailureValue)
            : Executor_(std::move(ExecutorValue)), DrainFailure_(DrainFailureValue)
        {
        }

        auto Seal() noexcept
            -> void override
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return true;
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (DrainFailure_.Failed())
                co_return std::unexpected(DrainFailure_);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        Net::any_io_executor Executor_;
        Prism::Fault::Failure DrainFailure_;
    };

    /** @brief 提供预设排空结果的测试载体。 */
    class ScriptedDrainTransmission final : public Prism::IoTransport
    {
    public:
        ScriptedDrainTransmission(Net::any_io_executor ExecutorValue,
            const Prism::Fault::Failure DrainFailure)
            : Prism::IoTransport(ExecutorValue),
              Activity_(Prism::Transport::MakeActivityGroup(Prism::IoTransport::Activity(),
                  MakeScriptedActivities(std::move(ExecutorValue), DrainFailure)))
        {
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_.load(std::memory_order_acquire);
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_.store(true, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        [[nodiscard]] static auto MakeScriptedActivities(Net::any_io_executor Executor,
            const Prism::Fault::Failure DrainFailure)
            -> std::vector<std::shared_ptr<Prism::Contract::TransportAction>>
        {
            std::vector<std::shared_ptr<Prism::Contract::TransportAction>> Activities;
            Activities.push_back(std::make_shared<ScriptedDrainActivity>(std::move(Executor), DrainFailure));
            return Activities;
        }

        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        std::atomic<bool> Closed_{false};
    };

    /** @brief 模拟已取消写入的测试载体。 */
    class CanceledWriteTransmission final : public Prism::IoTransport
    {
    public:
        explicit CanceledWriteTransmission(Net::any_io_executor Executor)
            : Prism::IoTransport(std::move(Executor))
        {
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_.load(std::memory_order_acquire);
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, {Prism::Fault::Code::Canceled}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_.store(true, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::atomic<bool> Closed_{false};
    };

    /** @brief 记录引擎及关联载体活动的排空退休结果。 */
    struct EngineDrainOutcome final
    {
        bool DrainSucceeded{false};
        bool EngineRetired{false};
        bool StreamActivityRetired{false};
        bool RawActivityRetired{false};
        std::size_t StreamsRemaining{0U};
        Prism::Fault::Failure DrainFailure;
    };

    /** @brief 配置引擎排空测试的关闭和运行状态。 */
    struct EngineDrainRequest final
    {
        bool CloseCancellation{false};
        bool RunCompleted{false};
        bool RecordAfterClose{false};
    };

    auto RunEngineDrain(Net::any_io_executor Executor, const EngineDrainRequest Request)
        -> Net::awaitable<EngineDrainOutcome>
    {
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        auto Stream = std::make_shared<Prism::Mux::H2Mux::Http2Stream>(State, 1);
        State->Streams.emplace(Stream->StreamId(), Stream);
        State->RunCompleted.store(Request.RunCompleted, std::memory_order_release);
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        if (Request.CloseCancellation)
        {
            State->Close();
            State->RecordCloseCancellation({Prism::Fault::Code::Canceled});
        }
        else
        {
            if (Request.RecordAfterClose)
                State->Close();
            State->RecordFailure({Prism::Fault::Code::Canceled});
        }

        const auto Drained = co_await State->Drain();
        EngineDrainOutcome Outcome;
        Outcome.DrainSucceeded = Drained.has_value();
        if (!Drained)
            Outcome.DrainFailure = Drained.error();
        Outcome.EngineRetired = State->Retired.load(std::memory_order_acquire);
        Outcome.StreamActivityRetired = Stream->Activity()->IsRetired();
        Outcome.StreamsRemaining = State->Streams.size();
        (void)Peer->Close();
        co_return Outcome;
    }

    auto RunEngineDrainTest(const EngineDrainRequest Request)
        -> EngineDrainOutcome
    {
        Net::io_context Io;
        EngineDrainOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunEngineDrain(Io.get_executor(), Request),
            [&Outcome, &Exception](std::exception_ptr Error, EngineDrainOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();
        EXPECT_FALSE(Exception);
        return Outcome;
    }

    auto RunCanceledEngineDrain(Net::any_io_executor Executor)
        -> Net::awaitable<EngineDrainOutcome>
    {
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->RunCompleted.store(true, std::memory_order_release);
        boost::system::error_code GateError;
        co_await State->DrainGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
        if (GateError)
        {
            co_return EngineDrainOutcome{false, false, false, false, 0U,
                Prism::Fault::FromNative(static_cast<std::error_code>(GateError))};
        }

        using DrainResult = std::expected<void, Prism::Fault::Failure>;
        auto Completed =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(State->Strand, 1U);
        Net::cancellation_signal Cancellation;
        EngineDrainOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(State->Strand, State->Drain(),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [Completed, &Outcome, &Exception](std::exception_ptr Error, DrainResult Result)
                {
                    Exception = std::move(Error);
                    Outcome.DrainSucceeded = Result.has_value();
                    if (!Result)
                        Outcome.DrainFailure = Result.error();
                    (void)Completed->try_send(boost::system::error_code{});
                }));
        co_await Net::post(State->Strand, Net::use_awaitable);
        Cancellation.emit(Net::cancellation_type::all);
        (void)State->DrainGate->try_send(boost::system::error_code{});
        co_await Completed->async_receive(Net::use_awaitable);
        if (Exception)
            Outcome.DrainSucceeded = false;
        Outcome.EngineRetired = State->Retired.load(std::memory_order_acquire);
        Outcome.RawActivityRetired = Raw->Activity()->IsRetired();
        (void)Peer->Close();
        co_return Outcome;
    }

    auto RunCanceledEngineDrainTest()
        -> EngineDrainOutcome
    {
        Net::io_context Io;
        EngineDrainOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunCanceledEngineDrain(Io.get_executor()),
            [&Outcome, &Exception](std::exception_ptr Error, EngineDrainOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();
        EXPECT_FALSE(Exception);
        return Outcome;
    }

    auto RunClosedFlush(Net::any_io_executor Executor)
        -> Net::awaitable<Prism::Mux::H2Mux::H2State::FlushResult>
    {
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        boost::system::error_code ConsumeError;
        co_await State->FlushGate->async_receive(Net::redirect_error(Net::use_awaitable, ConsumeError));
        if (ConsumeError)
            co_return Prism::Mux::H2Mux::H2State::FlushResult{
                Prism::Fault::FromNative(static_cast<std::error_code>(ConsumeError)), false};

        auto Completed =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(State->Strand, 1);
        Prism::Mux::H2Mux::H2State::FlushResult Result;
        std::exception_ptr Exception;
        Net::co_spawn(State->Strand, State->Flush(),
            [Completed, &Result, &Exception](std::exception_ptr Error,
                Prism::Mux::H2Mux::H2State::FlushResult Value)
            {
                Exception = std::move(Error);
                Result = std::move(Value);
                (void)Completed->try_send(boost::system::error_code{});
            });
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        State->Close();
        co_await Completed->async_receive(Net::use_awaitable);
        EXPECT_FALSE(Exception);
        (void)Peer->Close();
        co_return Result;
    }

    /** @brief 记录排队流控制的完成与排空结果。 */
    struct QueuedStreamControlOutcome final
    {
        bool Prepared{false};
        bool ControlQueuedBeforeClose{false};
        bool ControlCompleted{false};
        bool DrainSucceeded{false};
        bool EngineRetired{false};
        Prism::Fault::Failure FirstFailure{};
    };

    auto FinishQueuedStreamControlState(const std::shared_ptr<Prism::Mux::H2Mux::H2State>& State,
        const std::shared_ptr<Prism::MemStream>& Peer)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        State->Close();
        State->NotifyRunCompleted();
        const auto Result = co_await State->Drain();
        (void)Peer->Close();
        co_return Result;
    }

    /** @brief 持有流控制排队测试的会话和流。 */
    struct QueuedStreamControlFixture final
    {
        using StateType = Prism::Mux::H2Mux::H2State;
        using StreamType = Prism::Mux::H2Mux::Http2Stream;

        QueuedStreamControlFixture(std::shared_ptr<StateType> StateValue, const bool ResetStreamValue,
            const bool PrecloseSessionOnlyValue)
            : State(std::move(StateValue)), ResetStream(ResetStreamValue),
              PrecloseSessionOnly(PrecloseSessionOnlyValue)
        {
        }

        auto Prepare()
            -> void
        {
            State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
            const auto WeakState = std::weak_ptr<StateType>(State);
            State->Session->OnHeaders = [WeakState](const std::int32_t Id,
                                            const Prism::Http2::HeaderList& Headers, const bool EndStream)
            {
                if (const auto Value = WeakState.lock())
                    Value->OnHeaders(Id, Headers, EndStream);
            };
            State->Session->OnStreamClose = [WeakState](const Prism::Http2::StreamReceiveClosure& Closure)
            {
                if (const auto Value = WeakState.lock())
                    Value->OnRemoteClose(Closure);
            };
            Client = std::make_shared<Prism::Http2::Session>(State->Strand, false);
            Client->SendSettings();
            const auto StreamId = Client->OpenStream(
                Prism::Http2::HeaderList{{":method", "CONNECT"}, {":authority", "example.test:443"}},
                !PrecloseSessionOnly);
            std::vector<std::byte> Wire;
            std::error_code FeedError;
            if (!StreamId || !Client->Collect(Wire) || !State->Session->Feed(Wire, FeedError) || FeedError)
                return;
            const auto Iterator = State->Streams.find(*StreamId);
            if (Iterator == State->Streams.end())
                return;
            Stream = Iterator->second;
            if (PrecloseSessionOnly)
            {
                if (!State->Session->ResetStream(*StreamId, Prism::Http2::ErrorCancel))
                    return;
            }
            else if (State->Session->SubmitData(*StreamId, {}, true) !=
                Prism::Http2::SubmitDataStatus::Accepted)
                return;
            bool Accepted;
            if (ResetStream)
            {
                Accepted = static_cast<bool>(Stream->Cancel());
            }
            else
            {
                Accepted = static_cast<bool>(Stream->Close());
            }
            ControlAccepted = Accepted;
            Prepared = true;
        }

        std::shared_ptr<StateType> State;
        std::shared_ptr<Prism::Http2::Session> Client;
        std::shared_ptr<StreamType> Stream;
        bool ResetStream{false};
        bool PrecloseSessionOnly{false};
        bool Prepared{false};
        bool ControlAccepted{false};
    };

    auto RunQueuedStreamControl(const bool RequestRootClose, const bool ResetStream = false,
        const bool PrecloseSessionOnly = false)
        -> QueuedStreamControlOutcome
    {
        namespace H2Mux = Prism::Mux::H2Mux;
        Net::io_context Io;
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Io.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<H2Mux::H2State>(Raw, 2U);
        QueuedStreamControlFixture Fixture(State, ResetStream, PrecloseSessionOnly);
        Net::post(State->Strand, [&Fixture] { Fixture.Prepare(); });
        if (Io.run_one() == 0U)
            return {};

        QueuedStreamControlOutcome Outcome;
        Outcome.Prepared = Fixture.Prepared && Fixture.ControlAccepted && static_cast<bool>(Fixture.Stream);
        for (std::size_t Attempt = 0U;
            Outcome.Prepared && Attempt < 16U && !Fixture.Stream->HasPendingControl(); ++Attempt)
        {
            if (Io.run_one() == 0U)
                break;
        }
        Outcome.ControlQueuedBeforeClose = Fixture.Stream && Fixture.Stream->HasPendingControl();
        if (RequestRootClose && Outcome.ControlQueuedBeforeClose)
            State->CloseRequested.store(true, std::memory_order_release);
        for (std::size_t Attempt = 0U;
            Outcome.ControlQueuedBeforeClose && Attempt < 16U && Fixture.Stream->HasPendingControl();
            ++Attempt)
        {
            if (Io.run_one() == 0U)
                break;
        }
        Outcome.ControlCompleted = Fixture.Stream && !Fixture.Stream->HasPendingControl();
        Outcome.FirstFailure = State->FirstFailure.Load();

        std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
        std::exception_ptr DrainException;
        Io.restart();
        Net::co_spawn(Io, FinishQueuedStreamControlState(State, Peer),
            [&DrainResult, &DrainException](std::exception_ptr Error,
                std::expected<void, Prism::Fault::Failure> Result)
            {
                DrainException = std::move(Error);
                DrainResult.emplace(std::move(Result));
            });
        Io.run();
        EXPECT_FALSE(DrainException);
        EXPECT_TRUE(DrainResult.has_value());
        Outcome.DrainSucceeded = DrainResult && DrainResult->has_value();
        Outcome.EngineRetired = State->Retired.load(std::memory_order_acquire);
        Outcome.FirstFailure = State->FirstFailure.Load();
        return Outcome;
    }

    auto RunRawDrainScenario(Net::any_io_executor Executor, const Prism::Fault::Failure DrainFailure)
        -> Net::awaitable<EngineDrainOutcome>
    {
        auto Raw = std::make_shared<ScriptedDrainTransmission>(Executor, DrainFailure);
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->RunCompleted.store(true, std::memory_order_release);
        const auto Drained = co_await State->Drain();
        EngineDrainOutcome Outcome;
        Outcome.DrainSucceeded = Drained.has_value();
        if (!Drained)
            Outcome.DrainFailure = Drained.error();
        Outcome.EngineRetired = State->Retired.load(std::memory_order_acquire);
        Outcome.RawActivityRetired = Raw->Activity()->IsRetired();
        Outcome.StreamsRemaining = State->Streams.size();
        co_return Outcome;
    }

    auto RunRawDrainTest(const Prism::Fault::Failure DrainFailure)
        -> EngineDrainOutcome
    {
        Net::io_context Io;
        EngineDrainOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRawDrainScenario(Io.get_executor(), DrainFailure),
            [&Outcome, &Exception](std::exception_ptr Error, EngineDrainOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();
        EXPECT_FALSE(Exception);
        return Outcome;
    }

    auto RunCanceledWriteFlush(Net::any_io_executor Executor, const bool CloseRequested)
        -> Net::awaitable<Prism::Mux::H2Mux::H2State::FlushResult>
    {
        auto Raw = std::make_shared<CanceledWriteTransmission>(std::move(Executor));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
        State->Session->SendSettings();
        // 公开 Close 先发布意图，再由 strand 执行 State::Close。
        State->CloseRequested.store(CloseRequested, std::memory_order_release);
        co_return co_await State->Flush();
    }

    auto RunCanceledWriteFlushTest(const bool CloseRequested)
        -> Prism::Mux::H2Mux::H2State::FlushResult
    {
        Net::io_context Io;
        using Result = Prism::Mux::H2Mux::H2State::FlushResult;
        Result FlushResult;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunCanceledWriteFlush(Io.get_executor(), CloseRequested),
            [&FlushResult, &Exception](std::exception_ptr Error, Result Value)
            {
                Exception = std::move(Error);
                FlushResult = std::move(Value);
            });
        Io.run();
        EXPECT_FALSE(Exception);
        return FlushResult;
    }

    TEST(H2MuxEngineRetirement, CloseGateCanceledIsIgnoredAfterPhysicalRetirement)
    {
        const auto Outcome = RunEngineDrainTest({true, true});

        EXPECT_TRUE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.StreamActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

    TEST(H2MuxEngineRetirement, DrainCompletesAfterItsCallerIsCanceled)
    {
        const auto Outcome = RunCanceledEngineDrainTest();

        EXPECT_TRUE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.RawActivityRetired);
    }

    TEST(H2MuxEngineRetirement, CancellationBeforeCloseRemainsFailureAfterRetirement)
    {
        const auto Outcome = RunEngineDrainTest({false, true});

        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.StreamActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

    TEST(H2MuxEngineRetirement, UnmarkedCancellationAfterCloseRemainsFailure)
    {
        const auto Outcome = RunEngineDrainTest({false, true, true});

        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.StreamActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

    TEST(H2MuxEngineRetirement, CloseGateCanceledIsNotIgnoredWithoutRunRetirement)
    {
        const auto Outcome = RunEngineDrainTest({true, false});

        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.StreamActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

    TEST(H2MuxEngineRetirement, ClosingFlushGateProducesTaggedCancellation)
    {
        Net::io_context Io;
        Prism::Mux::H2Mux::H2State::FlushResult Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunClosedFlush(Io.get_executor()),
            [&Result, &Exception](std::exception_ptr Error, Prism::Mux::H2Mux::H2State::FlushResult Value)
            {
                Exception = std::move(Error);
                Result = std::move(Value);
            });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Result);
        EXPECT_EQ(Result.Error.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Result.CloseCanceled);
    }

    TEST(H2MuxEngineRetirement, QueuedFinIsSkippedAfterRootCloseRequest)
    {
        const auto Outcome = RunQueuedStreamControl(true);

        EXPECT_TRUE(Outcome.Prepared);
        EXPECT_TRUE(Outcome.ControlQueuedBeforeClose);
        EXPECT_TRUE(Outcome.ControlCompleted);
        EXPECT_EQ(Outcome.FirstFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.DrainSucceeded);
        EXPECT_TRUE(Outcome.EngineRetired);
    }

    TEST(H2MuxEngineRetirement, ClosedFinWithoutRootCloseRemainsConnectionAborted)
    {
        const auto Outcome = RunQueuedStreamControl(false);

        EXPECT_TRUE(Outcome.Prepared);
        EXPECT_TRUE(Outcome.ControlQueuedBeforeClose);
        EXPECT_TRUE(Outcome.ControlCompleted);
        EXPECT_EQ(Outcome.FirstFailure.Code, Prism::Fault::Code::ConnectionAborted);
        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_TRUE(Outcome.EngineRetired);
    }

    TEST(H2MuxEngineRetirement, ResetAfterRemoteStreamClosureDoesNotFailConnection)
    {
        const auto Outcome = RunQueuedStreamControl(false, true);

        EXPECT_TRUE(Outcome.Prepared);
        EXPECT_TRUE(Outcome.ControlQueuedBeforeClose);
        EXPECT_TRUE(Outcome.ControlCompleted);
        EXPECT_EQ(Outcome.FirstFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.DrainSucceeded);
        EXPECT_TRUE(Outcome.EngineRetired);
    }

    TEST(H2MuxEngineRetirement, ClosedResetWithoutRemoteClosureRemainsConnectionAborted)
    {
        const auto Outcome = RunQueuedStreamControl(false, true, true);

        EXPECT_TRUE(Outcome.Prepared);
        EXPECT_TRUE(Outcome.ControlQueuedBeforeClose);
        EXPECT_TRUE(Outcome.ControlCompleted);
        EXPECT_EQ(Outcome.FirstFailure.Code, Prism::Fault::Code::ConnectionAborted);
        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_TRUE(Outcome.EngineRetired);
    }

    TEST(H2MuxEngineRetirement, UnmarkedRawWriteCancellationRemainsFailure)
    {
        const auto Result = RunCanceledWriteFlushTest(false);

        EXPECT_EQ(Result.Error.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Result.CloseCanceled);
    }

    TEST(H2MuxEngineRetirement, CloseMarkedRawWriteCancellationIsTagged)
    {
        const auto Result = RunCanceledWriteFlushTest(true);

        EXPECT_EQ(Result.Error.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Result.CloseCanceled);
    }

    TEST(H2MuxEngineRetirement, RawDrainCancellationDoesNotErasePhysicalReceiptOrFailure)
    {
        const auto Outcome = RunRawDrainTest({Prism::Fault::Code::Canceled});

        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.RawActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

    TEST(H2MuxEngineRetirement, RawIoErrorRemainsFailureAfterPhysicalRetirement)
    {
        const auto Outcome = RunRawDrainTest({Prism::Fault::Code::IoError});

        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Outcome.EngineRetired);
        EXPECT_TRUE(Outcome.RawActivityRetired);
        EXPECT_EQ(Outcome.StreamsRemaining, 0U);
    }

} // namespace
