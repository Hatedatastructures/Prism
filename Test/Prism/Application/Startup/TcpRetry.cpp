/** @file TcpRetry.cpp @brief TCP quota 等待期间继续重试原关闭 owner。 */
#include <Prism/Application/Shutdown/Detail/DrainStage.hpp>
#include <Prism/Runtime/ConnGate.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Runtime = Prism::Application::App::AppState;
    using Gate = Prism::Runtime::Detail::ConnGate;

    /** @brief 第二次退休请求时最多归还一次测试配额。 */
    class RetryQuotaOwner final : public Prism::Executor::ClosingResource
    {
    public:
        explicit RetryQuotaOwner(std::shared_ptr<Gate::Quota> Value) : Quota_(std::move(Value))
        {
        }

        auto RequestRetirement()
            -> void override
        {
            if (Attempts_.fetch_add(1U, std::memory_order_acq_rel) != 0U &&
                !Retired_.exchange(true, std::memory_order_acq_rel))
                Gate::ReturnQuota(Quota_);
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return false;
        }

        [[nodiscard]] auto Attempts() const noexcept
            -> std::size_t
        {
            return Attempts_.load(std::memory_order_acquire);
        }

    private:
        std::shared_ptr<Gate::Quota> Quota_;
        std::atomic<std::size_t> Attempts_{0};
        std::atomic<bool> Retired_{false};
    };

    /** @brief 保存单次配额排空探针的状态和结果。 */
    struct Probe final
    {
        std::shared_ptr<Runtime> State;
        std::shared_ptr<Gate::Quota> Quota;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        bool TimedOut{false};
    };

    /**
     * @brief 驱动配额排空或超时，并停止重试后收集资源。
     * @param Value 通过共享所有权持有的探针状态。
     * @return 等待排空或超时分支及本地收尾完成。
     */
    auto RunProbe(std::shared_ptr<Probe> Value)
        -> Net::awaitable<void>
    {
        auto Retry = std::make_shared<Prism::Application::Shutdown::TcpClosingRetry>(
            Value->State, std::chrono::steady_clock::now() + std::chrono::seconds(1));
        Retry->Start();
        Net::steady_timer Deadline(Value->State->Io);
        Deadline.expires_after(std::chrono::seconds(2));
        boost::system::error_code Error;
        using Net::experimental::awaitable_operators::operator||;
        auto Result = co_await (Value->Quota->Drain.Drain() ||
                                Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error)));
        if (Result.index() == 0U)
            Value->Result.emplace(std::move(std::get<0>(Result)));
        else
            Value->TimedOut = true;
        Retry->Stop();
        if (Value->TimedOut)
            Gate::ReturnQuota(Value->Quota);
        Value->State->ClosingResources->Collect();
    }

    /** @brief 保存上一轮排空与重试并发运行的状态。 */
    struct PreviousDrainProbe final
    {
        explicit PreviousDrainProbe(std::shared_ptr<Runtime> Value)
            : State(std::move(Value)), Ready(State->Io, 1U)
        {
        }

        std::shared_ptr<Runtime> State;
        std::shared_ptr<Gate::Quota> Quota;
        std::shared_ptr<RetryQuotaOwner> Owner;
        Net::experimental::channel<void(boost::system::error_code)> Ready;
        std::optional<std::expected<void, Prism::Fault::Failure>> Previous;
        std::optional<std::expected<void, Prism::Fault::Failure>> Retry;
        bool PreviousAcquired{false};
    };

    /**
     * @brief 记录原排空预约并等待配额排空。
     * @param Value 通过共享所有权持有的探针状态。
     * @return 等待原排空结果写入探针。
     */
    auto RunPreviousDrain(std::shared_ptr<PreviousDrainProbe> Value)
        -> Net::awaitable<void>
    {
        Prism::Application::Shutdown::OwnerDrainAttempt Attempt(Value->State->TcpOwnerDrainRunning);
        Value->PreviousAcquired = static_cast<bool>(Attempt);
        (void)Value->Ready.try_send(boost::system::error_code{});
        Value->Previous.emplace(co_await Value->Quota->Drain.Drain());
    }

    /**
     * @brief 等待原排空尝试通知后执行关闭重试。
     * @param Value 通过共享所有权持有的探针状态。
     * @return 等待重试结果和未退休配额的本地归还。
     */
    auto RunRetryWhilePreviousInFlight(std::shared_ptr<PreviousDrainProbe> Value)
        -> Net::awaitable<void>
    {
        co_await Value->Ready.async_receive(Net::use_awaitable);
        auto Retry = std::make_shared<Prism::Application::Shutdown::TcpClosingRetry>(
            Value->State, std::chrono::steady_clock::now() + std::chrono::seconds(1));
        Value->Retry.emplace(co_await Prism::Application::Shutdown::DrainTcpListeners(Value->State, Retry));
        if (!Value->Owner->IsRetired())
            Gate::ReturnQuota(Value->Quota);
    }
}

TEST(PrismApplicationShutdown, RetriesClosingStorageWhileWaitingForTcpQuota)
{
    auto State =
        std::make_shared<Runtime>(Runtime::Options{1, Prism::GenerationId{1}, Prism::Network::Dns::Config{}});
    State->Process.reset();
    auto Quota = std::make_shared<Gate::Quota>(1U, State->Io.get_executor());
    ASSERT_TRUE(Gate::TryAcquire(Quota));
    auto Owner = std::make_shared<RetryQuotaOwner>(Quota);
    State->ClosingResources->Retain(Owner);
    auto Value = std::make_shared<Probe>();
    Value->State = State;
    Value->Quota = Quota;
    std::exception_ptr Error;
    Net::co_spawn(State->Io, RunProbe(Value),
                  [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
    State->Io.run();

    ASSERT_FALSE(Error);
    EXPECT_FALSE(Value->TimedOut);
    ASSERT_TRUE(Value->Result);
    EXPECT_TRUE(*Value->Result);
    EXPECT_GE(Owner->Attempts(), 2U);
    EXPECT_TRUE(Owner->IsRetired());
    EXPECT_EQ(Quota->Active.load(), 0U);
    EXPECT_EQ(State->ClosingResources->Pending(), 0U);
}

TEST(PrismApplicationShutdown, RetryDrivesClosingStorageWhilePreviousTcpOwnerIsInFlight)
{
    auto State =
        std::make_shared<Runtime>(Runtime::Options{1, Prism::GenerationId{1}, Prism::Network::Dns::Config{}});
    State->Process.reset();
    auto Value = std::make_shared<PreviousDrainProbe>(State);
    Value->Quota = std::make_shared<Gate::Quota>(1U, State->Io.get_executor());
    ASSERT_TRUE(Gate::TryAcquire(Value->Quota));
    Value->Owner = std::make_shared<RetryQuotaOwner>(Value->Quota);
    State->ClosingResources->Retain(Value->Owner);
    std::exception_ptr PreviousException;
    std::exception_ptr RetryException;
    Net::co_spawn(State->Io, RunPreviousDrain(Value),
                  [&PreviousException, Value](std::exception_ptr Error)
                  {
                      PreviousException = std::move(Error);
                      if (PreviousException)
                          (void)Value->Ready.try_send(boost::system::error_code{});
                  });
    Net::co_spawn(State->Io, RunRetryWhilePreviousInFlight(Value),
                  [&RetryException, Value](std::exception_ptr Error)
                  {
                      RetryException = std::move(Error);
                      if (RetryException && !Value->Owner->IsRetired())
                          Gate::ReturnQuota(Value->Quota);
                  });
    State->Io.run();

    ASSERT_FALSE(PreviousException);
    ASSERT_FALSE(RetryException);
    EXPECT_TRUE(Value->PreviousAcquired);
    ASSERT_TRUE(Value->Previous);
    EXPECT_TRUE(*Value->Previous);
    ASSERT_TRUE(Value->Retry);
    EXPECT_TRUE(*Value->Retry);
    EXPECT_GE(Value->Owner->Attempts(), 2U);
    EXPECT_TRUE(Value->Owner->IsRetired());
    EXPECT_EQ(Value->Quota->Active.load(), 0U);
    EXPECT_FALSE(State->TcpOwnerDrainRunning.load());
}
