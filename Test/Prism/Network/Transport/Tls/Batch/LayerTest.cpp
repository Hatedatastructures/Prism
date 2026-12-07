/**
 * @file LayerTest.cpp
 * @brief 真实 TLS 握手、密文预读、终态和双向装饰链回归。
 */
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "../Session/TlsProbe.hpp"
#include "LayerFix.hpp"

namespace
{
    /** @brief 借用 TLS 层场景的结果、事件循环及执行器。 */
    struct ScenarioRun final
    {
        /** @brief 本次测试选择的 TLS 层场景。 */
        ScenarioKind Kind;

        /** @brief 接收场景观察值的借用结果。 */
        ScenarioResult& Result;

        /** @brief 驱动场景的借用事件循环。 */
        Net::io_context& Context;

        /** @brief 场景操作使用的执行器。 */
        Net::any_io_executor Executor;
    };

    /**
     * @brief 驱动场景并在业务结束或失败后清理夹具。
     * @param Run 场景配置及借用的结果、执行上下文，须在任务和计时器回调结束前有效。
     * @return 等待业务和清理结束；清理完成后重新抛出捕获的业务异常。
     */
    auto ReadScenario(ScenarioRun Run)
        -> Net::awaitable<void>
    {
        LayerFix Fixture(Run.Context, Run.Kind, Run.Executor);
        Fixture.ArmDeadline(Run.Result);
        std::exception_ptr BusinessFailure;
        try
        {
            co_await Fixture.Handshake(Run.Result);
            if (Run.Kind == ScenarioKind::TerminalPrefix)
                co_await Fixture.ReadTerminal(Run.Result);
            else if (Run.Kind == ScenarioKind::OpaqueDecorator ||
                Run.Kind == ScenarioKind::DirectOpaqueDecorator)
                co_await Fixture.Duplex(Run.Result);
            else if (Run.Kind == ScenarioKind::DirectNestedPrefix)
                co_await Fixture.Duplex(Run.Result);
            else if (Run.Kind == ScenarioKind::DirectNestedBackpressure)
            {
                co_await Fixture.Duplex(Run.Result);
                for (std::size_t Turn = 0; Turn < 2; ++Turn)
                    co_await Net::post(Run.Executor, Net::use_awaitable);
                co_await Fixture.BackpressuredWrite(Run.Result);
            }
            else
                co_await Fixture.ReadPayload(Run.Result);
        }
        catch (...)
        {
            BusinessFailure = std::current_exception();
        }
        Fixture.ProbeDirectLease(Run.Result);
        co_await Fixture.Close(Run.Result);
        if (BusinessFailure)
            std::rethrow_exception(BusinessFailure);
        Run.Result.Completed = true;
    }

    /**
     * @brief 运行 TLS 层场景并回收事件循环线程。
     * @param Kind 指定要运行的载体装饰链和场景。
     * @return 场景记录的结果；协程报告异常时重新抛出。
     */
    [[nodiscard]] auto RunScenario(ScenarioKind Kind)
        -> ScenarioResult
    {
        Net::io_context Context;
        ScenarioResult Result;
        std::exception_ptr Exception;
        const bool Direct = Kind == ScenarioKind::DirectNestedPrefix ||
            Kind == ScenarioKind::DirectNestedBackpressure || Kind == ScenarioKind::DirectOpaqueDecorator;
        const Net::strand<Net::any_io_executor> DirectExecutor(Context.get_executor());
        Net::any_io_executor Executor;
        if (Direct)
        {
            Executor = Net::any_io_executor(DirectExecutor);
        }
        else
        {
            Executor = Net::any_io_executor(Context.get_executor());
        }
        Net::co_spawn(Executor, ReadScenario({Kind, Result, Context, Executor}),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        std::thread Worker;
        if (Kind == ScenarioKind::OpaqueDecorator || Kind == ScenarioKind::DirectOpaqueDecorator)
            Worker = std::thread([&Context] { Context.run(); });
        Context.run();
        if (Worker.joinable())
            Worker.join();
        if (Exception)
            std::rethrow_exception(Exception);
        return Result;
    }

    /** @brief 保存延迟关闭场景的载体和关闭、排空观察值。 */
    struct DeferredCloseState final
    {
        /** @brief 正在验证延迟关闭的可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Carrier;

        /** @brief 关闭请求是否被接受。 */
        bool CloseAccepted{false};

        /** @brief 首次关闭派发是否因活动操作而暂时阻塞。 */
        bool ClosePending{false};

        /** @brief 持有操作预约时套接字是否仍打开。 */
        bool StillOpenWhileOperationHeld{false};

        /** @brief 第二次获取预约前是否仍有活动直接操作。 */
        bool ActiveBeforeSecondAcquire{false};

        /** @brief 关闭开始后第二次预约是否被拒绝。 */
        bool SecondAcquireRejected{false};

        /** @brief 首次等待关闭派发得到的失败原因。 */
        Prism::Fault::Failure FirstDispatchFailure;

        /** @brief 释放预约后排空活动得到的失败原因。 */
        Prism::Fault::Failure DrainFailure;

        /** @brief 预约释放前后的套接字打开状态。 */
        std::array<bool, 2> OpenSnapshots{};

        /** @brief 预约释放前后的活动退休状态。 */
        std::array<bool, 2> RetiredSnapshots{};

        /** @brief 测试主动调用关闭的次数。 */
        std::size_t CloseCalls{0};

        /** @brief 测试主动等待排空的次数。 */
        std::size_t DrainCalls{0};

        /** @brief 由阻塞后成功排空推断的最少重试次数。 */
        std::size_t RetryLowerBound{0};

        /** @brief 看门狗是否超时。 */
        bool TimedOut{false};

        /** @brief 场景协程完成回调交付的异常。 */
        std::exception_ptr Failure;
    };

    /**
     * @brief 检查活动直接操作期间的延迟关闭及释放后的排空。
     * @param State 协程持有并更新的载体和观察结果。
     * @return 等待结束表示预约、关闭派发及排空观察完成；准备失败时抛出异常。
     */
    auto RunDeferredClose(std::shared_ptr<DeferredCloseState> State)
        -> Net::awaitable<void>
    {
        auto Operation = State->Carrier->AcquireDirectOperation();
        if (!Operation)
            throw std::runtime_error("direct-operation reservation was rejected");
        ++State->CloseCalls;
        const auto Closed = State->Carrier->Close();
        if (!Closed)
            throw std::runtime_error("direct-operation close was rejected");
        State->CloseAccepted = true;
        const auto Pending = co_await State->Carrier->AwaitCloseDispatch();
        if (!Pending)
            State->FirstDispatchFailure = Pending.error();
        State->ClosePending = !Pending && Pending.error().Code == Prism::Fault::Code::WouldBlock;
        State->StillOpenWhileOperationHeld = State->Carrier->IsOpen();
        State->ActiveBeforeSecondAcquire = State->Carrier->HasActiveDirectOperation();
        State->OpenSnapshots[0] = State->Carrier->IsOpen();
        State->RetiredSnapshots[0] = State->Carrier->Activity()->IsRetired();
        auto Second = State->Carrier->AcquireDirectOperation();
        State->SecondAcquireRejected = !Second;
        Second.reset();
        Operation.reset();
        ++State->DrainCalls;
        const auto Result = co_await State->Carrier->Activity()->Drain();
        if (!Result)
            State->DrainFailure = Result.error();
        State->RetryLowerBound = 0U;
        if (State->ClosePending && Result.has_value())
        {
            State->RetryLowerBound = 1U;
        }
        State->OpenSnapshots[1] = State->Carrier->IsOpen();
        State->RetiredSnapshots[1] = State->Carrier->Activity()->IsRetired();
    }

    /** @brief 保存中继预约释放前后的打开状态及结果。 */
    struct RelayOpenState final
    {
        /** @brief 用于中继打开测试的可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Carrier;

        /** @brief 驱动中继打开和看门狗的执行器。 */
        Net::any_io_executor Executor;

        /** @brief 打开请求是否被看门狗超时截断。 */
        bool Guarded{false};

        /** @brief 持有直接预约时中继打开是否被拒绝。 */
        bool Rejected{false};

        /** @brief 拒绝打开后载体是否仍打开。 */
        bool StillOpen{false};

        /** @brief 释放预约后是否成功重新打开中继。 */
        bool OpenedAfterRelease{false};

        /** @brief 重新打开的中继是否成功结束。 */
        bool ReopenedFinished{false};

        /** @brief 重新打开后的结束、关闭派发和排空是否均成功。 */
        bool Cleaned{false};

        /** @brief 场景协程完成回调交付的异常。 */
        std::exception_ptr Failure;
    };

    /**
     * @brief 检查活动直接预约阻止中继打开，并在释放后重试。
     * @param State 协程持有并更新的载体、执行器和结果。
     * @return 等待结束表示打开及对应清理尝试结束；获取预约失败时抛出异常。
     */
    auto RunRejectedRelayOpen(std::shared_ptr<RelayOpenState> State)
        -> Net::awaitable<void>
    {
        auto Operation = State->Carrier->AcquireDirectOperation();
        if (!Operation)
            throw std::runtime_error("direct-operation reservation was rejected");

        Net::steady_timer Guard(State->Executor);
        Guard.expires_after(std::chrono::seconds(2));
        auto OpenTask = Prism::Transport::RelaySession::Open(State->Carrier, State->Executor);
        auto Race = co_await Net::experimental::awaitable_operators::operator||(std::move(OpenTask),
            Guard.async_wait(Net::use_awaitable));
        (void)Guard.cancel();
        if (Race.index() == 1U)
        {
            State->Guarded = true;
            Operation.reset();
            const auto Closed = State->Carrier->Close();
            EXPECT_TRUE(Closed.has_value()) << "carrier close after guard failed";
            if (Closed)
            {
                const auto Drained = co_await State->Carrier->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value()) << "carrier drain after guard failed";
            }
            co_return;
        }

        auto Session = std::move(std::get<0>(Race));
        State->Rejected = !Session;
        State->StillOpen = State->Carrier->IsOpen();
        if (Session)
        {
            EXPECT_TRUE(Session->Finish().has_value()) << "unexpected session finish failed";
            Session.reset();
        }
        Operation.reset();
        auto Reopened = co_await Prism::Transport::RelaySession::Open(State->Carrier, State->Executor);
        State->OpenedAfterRelease = Reopened != nullptr;
        if (Reopened)
        {
            State->ReopenedFinished = Reopened->Finish().has_value();
            Reopened.reset();
        }
        const auto Closed = State->Carrier->Close();
        bool Delivered = false;
        if (Closed)
            Delivered = (co_await State->Carrier->AwaitCloseDispatch()).has_value();
        const auto Result = co_await State->Carrier->Activity()->Drain();
        State->Cleaned = State->ReopenedFinished && Closed.has_value() && Delivered && Result.has_value();
    }
} // namespace

/** @brief 验证嵌套预读层中的数据先于底层套接字读取。 */
TEST(TlsIoLayer, ReadsEveryNestedPreviewBeforeTheSocket)
{
    const auto Result = RunScenario(ScenarioKind::NestedPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
}

/** @brief 验证最后的预读字节与粘滞终态均被保留。 */
TEST(TlsIoLayer, PreservesLastPrefixBytesAndStickyTerminal)
{
    const auto Result = RunScenario(ScenarioKind::TerminalPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.SocketBytesPreserved);
    EXPECT_EQ(Result.StickyBytes, 0U);
    EXPECT_EQ(Result.StickyError, Net::error::connection_reset);
}

/** @brief 验证读写操作经过不透明装饰器。 */
TEST(TlsIoLayer, PreservesOpaqueDecoratorReadsAndWrites)
{
    const auto Result = RunScenario(ScenarioKind::OpaqueDecorator);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.WrittenBytesMatch);
    EXPECT_GT(Result.DecoratorReads, 0U);
    EXPECT_GT(Result.DecoratorWrites, 0U);
    EXPECT_EQ(Result.RelayAcquisitions, 0U);
}

/** @brief 验证直接操作租约跨嵌套预读层保持有效。 */
TEST(TlsIoLayer, HoldsOwningLeaseAcrossDirectNestedPreview)
{
    const auto Result = RunScenario(ScenarioKind::DirectNestedPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.DirectLeaseProbed);
    EXPECT_TRUE(Result.DirectLeaseHeld);
    EXPECT_TRUE(Result.WrittenBytesMatch);
}

/** @brief 验证真实 TLS 背压写入完成前保留叶载体直接操作。 */
TEST(TlsIoLayer, RealTlsWriteHoldsLeafDirectOperationUntilCompletion)
{
    const auto Result = RunScenario(ScenarioKind::DirectNestedBackpressure);
    ASSERT_FALSE(Result.CompletionTimedOut);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    ASSERT_TRUE(Result.WrittenBytesMatch);
    ASSERT_TRUE(Result.SocketBuffersConfigured);
    ASSERT_TRUE(Result.DirectIdleBeforeWrite);
    ASSERT_TRUE(Result.PendingWriteObserved);
    ASSERT_TRUE(Result.PendingWriteZeroBytes);
    ASSERT_TRUE(Result.BackpressureReleased);
    ASSERT_TRUE(Result.WriteCompletionObserved);
    ASSERT_TRUE(Result.WriteCanceled)
        << "error=" << Result.WriteCompletionError.message() << ", bytes=" << Result.WriteCompletedBytes;
    ASSERT_TRUE(Result.DirectOperationReleased);
    ASSERT_TRUE(Result.Drained);
}

/** @brief 验证取得租约前拒绝绕过支持中继的不透明装饰器。 */
TEST(TlsIoLayer, RejectsRelayCapableOpaqueDecoratorBeforeLease)
{
    const auto Result = RunScenario(ScenarioKind::DirectOpaqueDecorator);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.WrittenBytesMatch);
    EXPECT_GT(Result.DecoratorReads, 0U);
    EXPECT_GT(Result.DecoratorWrites, 0U);
    EXPECT_EQ(Result.RelayAcquisitions, 0U);
}

/** @brief 验证叶载体关闭等待活动直接操作释放。 */
TEST(TlsIoLayer, DefersLeafCloseUntilDirectOperationReturns)
{
    Net::io_context Context;
    auto Pair = ConnectLoopback(Context.get_executor());
    auto State = std::make_shared<DeferredCloseState>();
    State->Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));

    Net::steady_timer Watchdog(Context);
    Watchdog.expires_after(std::chrono::seconds(5));
    Watchdog.async_wait(
        [State, &Context](const boost::system::error_code& Error)
        {
            if (Error)
                return;
            State->TimedOut = true;
            (void)State->Carrier->Cancel();
            (void)State->Carrier->Close();
            Context.stop();
        });

    Net::co_spawn(Context, RunDeferredClose(State),
        [State, &Watchdog](std::exception_ptr Error)
        {
            State->Failure = std::move(Error);
            (void)Watchdog.cancel();
        });
    Context.run();
    std::cout << "[DeferredClose] first=" << State->FirstDispatchFailure.Succeeded()
              << " first.code=" << static_cast<int>(State->FirstDispatchFailure.Code)
              << " first.native=" << State->FirstDispatchFailure.Native.category().name() << ':'
              << State->FirstDispatchFailure.Native.value() << " drain=" << State->DrainFailure.Succeeded()
              << " drain.code=" << static_cast<int>(State->DrainFailure.Code)
              << " drain.native=" << State->DrainFailure.Native.category().name() << ':'
              << State->DrainFailure.Native.value() << " close.calls=" << State->CloseCalls
              << " retry.min=" << State->RetryLowerBound << " drain.calls=" << State->DrainCalls << " open=["
              << State->OpenSnapshots[0] << ',' << State->OpenSnapshots[1] << "] retired=["
              << State->RetiredSnapshots[0] << ',' << State->RetiredSnapshots[1] << ']' << std::endl;
    if (State->Failure)
        std::rethrow_exception(State->Failure);
    ASSERT_FALSE(State->TimedOut);
    EXPECT_TRUE(State->CloseAccepted);
    EXPECT_TRUE(State->ClosePending);
    EXPECT_TRUE(State->StillOpenWhileOperationHeld);
    EXPECT_TRUE(State->ActiveBeforeSecondAcquire);
    EXPECT_TRUE(State->SecondAcquireRejected);
    EXPECT_EQ(State->CloseCalls, 1U);
    EXPECT_EQ(State->DrainCalls, 1U);
    EXPECT_EQ(State->RetryLowerBound, 1U);
    EXPECT_FALSE(State->OpenSnapshots[1]);
    EXPECT_TRUE(State->DrainFailure.Succeeded());
    EXPECT_TRUE(State->RetiredSnapshots[1]);
}

/** @brief active direct token 必须让 RelaySession::Open 立即拒绝，而不是等待释放。 */
TEST(TlsIoLayer, RejectsRelayOpenWhileDirectOperationActive)
{
    Net::io_context Context;
    const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
    auto Pair = ConnectLoopback(Strand);
    auto State = std::make_shared<RelayOpenState>();
    State->Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
    State->Executor = Net::any_io_executor(Strand);
    Net::co_spawn(Strand, RunRejectedRelayOpen(State),
        [State](std::exception_ptr Error) { State->Failure = std::move(Error); });
    Context.run();
    if (State->Failure)
        std::rethrow_exception(State->Failure);
    EXPECT_FALSE(State->Guarded);
    EXPECT_TRUE(State->Rejected);
    EXPECT_TRUE(State->StillOpen);
    EXPECT_TRUE(State->OpenedAfterRelease);
    EXPECT_TRUE(State->ReopenedFinished);
    EXPECT_TRUE(State->Cleaned);
}
