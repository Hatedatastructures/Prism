/** @file RaceClTest.cpp @brief 并发 Drain 在关闭提交失败后的重试测试。 */

#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    using CloseResult = std::expected<void, Prism::Fault::Failure>;
    using DrainResult = std::expected<void, Prism::Fault::Failure>;
    constexpr auto WaitTimeout = std::chrono::seconds{5};

    /** @brief 在线程中驱动测试事件循环并在析构时收尾。 */
    class ContextThread final
    {
    public:
        explicit ContextThread(Net::io_context& Io)
            : Io_(Io), Work_(Net::make_work_guard(Io)), Thread_([&Io] { Io.run(); })
        {
        }

        ~ContextThread()
        {
            Work_.reset();
            Thread_.request_stop();
            Io_.stop();
            Thread_.join();
        }

    private:
        Net::io_context& Io_;
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        std::jthread Thread_;
    };

    /** @brief 协调关闭提交测试中的进入和放行。 */
    struct SubmissionGate final
    {
        SubmissionGate() : Release(1)
        {
        }

        std::promise<void> Entered;
        std::latch Release;
    };

    /** @brief 在测试结束时放行受控的关闭提交。 */
    class SubmissionRelease final
    {
    public:
        explicit SubmissionRelease(std::shared_ptr<SubmissionGate> Gate) : Gate_(std::move(Gate))
        {
        }

        ~SubmissionRelease()
        {
            if (Gate_)
            {
                Gate_->Release.count_down();
            }
        }

        auto Now() noexcept
            -> void
        {
            if (const auto Gate = std::exchange(Gate_, {}))
            {
                Gate->Release.count_down();
            }
        }

    private:
        std::shared_ptr<SubmissionGate> Gate_;
    };

    /** @brief 记录协议关闭和排空次数以供测试断言。 */
    class ProbeLifecycle : public Prism::Protocols::QuicLife
    {
    public:
        explicit ProbeLifecycle(Prism::Protocols::QuicPrep Input)
            : Prism::Protocols::QuicLife(std::move(Input))
        {
        }

        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

        auto RecordWouldBlockForTest() noexcept
            -> void
        {
            RecordProtocolFailure({Prism::Fault::Code::WouldBlock});
        }

    protected:
        auto CloseProtocol()
            -> void override
        {
            CloseCalls_.fetch_add(1);
        }

        [[nodiscard]] auto DrainProtocol()
            -> Net::awaitable<DrainResult> override
        {
            DrainCalls_.fetch_add(1);
            co_return DrainResult{};
        }

    private:
        std::atomic<std::size_t> CloseCalls_{0};
        std::atomic<std::size_t> DrainCalls_{0};
    };

    /** @brief 暂停首次关闭提交并返回失败以测试重试。 */
    class GatedRetryingLifecycle final : public ProbeLifecycle
    {
    public:
        GatedRetryingLifecycle(Prism::Protocols::QuicPrep Input, std::shared_ptr<SubmissionGate> Gate)
            : ProbeLifecycle(std::move(Input)), Gate_(std::move(Gate))
        {
        }

    protected:
        [[nodiscard]] auto PostCloseFinalizer()
            -> CloseResult override
        {
            if (PostAttempts_.fetch_add(1) == 0U)
            {
                Gate_->Entered.set_value();
                Gate_->Release.wait();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            return ProbeLifecycle::PostCloseFinalizer();
        }

    private:
        std::shared_ptr<SubmissionGate> Gate_;
        std::atomic<std::size_t> PostAttempts_{0};
    };

    /** @brief 在首次关闭提交时抛出故障以测试重试。 */
    class ThrowingPostLifecycle final : public ProbeLifecycle
    {
    public:
        using ProbeLifecycle::ProbeLifecycle;

    protected:
        [[nodiscard]] auto PostCloseFinalizer()
            -> CloseResult override
        {
            if (PostAttempts_.fetch_add(1) == 0U)
            {
                throw Prism::Fault::Failure{Prism::Fault::Code::Timeout};
            }
            return ProbeLifecycle::PostCloseFinalizer();
        }

    private:
        std::atomic<std::size_t> PostAttempts_{0};
    };

    /** @brief 记录排空协程的异常和结果。 */
    struct DrainObservation final
    {
        std::exception_ptr Exception;
        std::optional<DrainResult> Result;
    };

    [[nodiscard]] auto RunDrain(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::QuicConnectionOwner> Owner)
        -> DrainObservation
    {
        DrainObservation Observation;
        Net::co_spawn(Io, Owner->Drain(),
            [&Observation](std::exception_ptr Error, DrainResult Result)
            {
                Observation.Exception = std::move(Error);
                Observation.Result.emplace(std::move(Result));
            });
        Io.run();
        return Observation;
    }
} // namespace

TEST(QuicLifecycleFailure, ConcurrentDrainRetriesAfterPostFailure)
{
    Net::io_context ControlIo;
    Net::io_context FirstCallerIo;
    const auto ControlExecutor = Net::any_io_executor(ControlIo.get_executor());
    const auto FirstCaller = Net::any_io_executor(FirstCallerIo.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{88}, "quic-lifecycle-wake-retry");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Gate = std::make_shared<SubmissionGate>();
    auto Lifetime = std::make_shared<Prism::Protocols::QuicState>(ControlExecutor);
    auto ClosedCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<GatedRetryingLifecycle>(
        Prism::Protocols::QuicPrep{Prism::Contract::QuicListenerResources{ControlExecutor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, [ClosedCalls] { ClosedCalls->fetch_add(1); },
                Ingress->Metadata(), std::move(*GenerationUse)},
            Lifetime, Ingress->GenerationOwner(), {}},
        Gate);
    ASSERT_TRUE(Lifetime->Track(Owner));

    ContextThread ControlRunner(ControlIo);
    ContextThread FirstRunner(FirstCallerIo);
    SubmissionRelease ReleaseGate(Gate);
    std::promise<CloseResult> FirstResult;
    auto FirstFuture = FirstResult.get_future();
    Net::post(FirstCaller, [Owner, &FirstResult] { FirstResult.set_value(Owner->RequestClose()); });
    ASSERT_EQ(Gate->Entered.get_future().wait_for(WaitTimeout), std::future_status::ready);

    std::promise<DrainResult> BindingDone;
    auto BindingFuture = BindingDone.get_future();
    Net::co_spawn(ControlExecutor, Lifetime->Drain(),
        [&BindingDone](std::exception_ptr Error, DrainResult Result)
        {
            EXPECT_FALSE(Error);
            BindingDone.set_value(std::move(Result));
        });
    std::promise<void> BindingObserved;
    auto BindingObservedFuture = BindingObserved.get_future();
    Net::post(ControlExecutor, [&BindingObserved] { BindingObserved.set_value(); });
    ASSERT_EQ(BindingObservedFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(Lifetime->PendingCloseFailure());

    ReleaseGate.Now();
    ASSERT_EQ(FirstFuture.wait_for(WaitTimeout), std::future_status::ready);
    const auto FirstClose = FirstFuture.get();
    ASSERT_FALSE(FirstClose);
    EXPECT_EQ(FirstClose.error().Code, Prism::Fault::Code::IoError);
    ASSERT_EQ(BindingFuture.wait_for(WaitTimeout), std::future_status::ready);
    const auto BindingDrain = BindingFuture.get();
    ASSERT_TRUE(BindingDrain);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_EQ(ClosedCalls->load(), 1U);
    EXPECT_TRUE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, WouldBlockIsNotPermanentProtocolFailure)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{89}, "quic-would-block-filter");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Owner = std::make_shared<ProbeLifecycle>(
        Prism::Protocols::QuicPrep{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, {}, Ingress->Metadata(), std::move(*GenerationUse)},
            {}, Ingress->GenerationOwner(), {}});

    Owner->RecordWouldBlockForTest();
    const auto Observation = RunDrain(Io, Owner);
    ASSERT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    EXPECT_TRUE(*Observation.Result);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, PostExceptionIsTypedAndRetriable)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{90}, "quic-post-exception");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Owner = std::make_shared<ThrowingPostLifecycle>(
        Prism::Protocols::QuicPrep{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, {}, Ingress->Metadata(), std::move(*GenerationUse)},
            {}, Ingress->GenerationOwner(), {}});

    const auto Rejected = Owner->RequestClose();
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::Timeout);
    EXPECT_EQ(Owner->CloseCalls(), 0U);
    ASSERT_TRUE(Owner->RequestClose());

    const auto Observation = RunDrain(Io, Owner);
    ASSERT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    EXPECT_TRUE(*Observation.Result);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
}
