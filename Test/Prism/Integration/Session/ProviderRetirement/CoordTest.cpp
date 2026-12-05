/** @file CoordTest.cpp @brief 验证并发 provider drain 共用一次 attempt。 */
#include <Prism/Protocols/Common/Provider/Drain/Attempt.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <utility>

namespace Prism::Testing
{
    namespace Net = boost::asio;

    using ProviderDrainOutcome = Prism::Protocols::Detail::ProviderDrainOutcome;
    using ProviderDrainState = Prism::Protocols::Detail::ProviderDrainState;

    inline constexpr std::size_t ProviderDrainWaiterCount{8U};

    /** @brief 保存加入排空尝试时的预约错误和排空结果。 */
    struct ProviderDrainJoinResult final
    {
        std::optional<Prism::Fault::Failure> AcquireFailure;
        std::optional<ProviderDrainOutcome> Outcome;
    };

    /** @brief 持有并发排空协调器、等待者结果及完成信号。 */
    struct ProviderDrainCoordinatorTestState final
    {
        using Coordinator = Prism::Protocols::Detail::ProviderSessionDrainCoordinator;
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        explicit ProviderDrainCoordinatorTestState(Net::any_io_executor Executor)
            : Value(std::make_shared<Coordinator>()), Ready(std::move(Executor), ProviderDrainWaiterCount)
        {
        }

        std::shared_ptr<Coordinator> Value;
        Signal Ready;
        std::optional<Coordinator::DrainTurn> Owner;
        std::size_t NewOwners{0U};
        std::array<ProviderDrainJoinResult, ProviderDrainWaiterCount> JoinResults;
        std::exception_ptr Exception;
    };

    [[nodiscard]] auto JoinProviderDrain(const std::shared_ptr<ProviderDrainCoordinatorTestState>& State,
        const std::size_t Index)
        -> Net::awaitable<void>
    {
        (void)State->Ready.try_send(boost::system::error_code{});
        auto Acquired = co_await State->Value->Acquire();
        if (!Acquired)
        {
            State->JoinResults[Index].AcquireFailure = Acquired.error();
            co_return;
        }
        if (Acquired->IsOwner())
        {
            ++State->NewOwners;
        }
        State->JoinResults[Index].Outcome = Acquired->Outcome();
    }

    [[nodiscard]] auto HoldProviderDrain(const std::shared_ptr<ProviderDrainCoordinatorTestState>& State,
        const std::optional<ProviderDrainOutcome> Published)
        -> Net::awaitable<void>
    {
        auto Acquired = co_await State->Value->Acquire();
        if (!Acquired || !Acquired->IsOwner())
        {
            co_return;
        }
        State->Owner.emplace(std::move(*Acquired));
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0U; Index < ProviderDrainWaiterCount; ++Index)
        {
            Net::co_spawn(Executor, JoinProviderDrain(State, Index),
                [State](std::exception_ptr Error)
                {
                    if (Error)
                        State->Exception = std::move(Error);
                });
        }
        for (std::size_t Index = 0U; Index < ProviderDrainWaiterCount; ++Index)
        {
            boost::system::error_code Error;
            co_await State->Ready.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        }
        if (Published)
        {
            State->Owner->SetResult(*Published);
        }
        State->Owner.reset();
    }

    [[nodiscard]] auto RunProviderDrainBatch(Net::io_context& Context,
        const std::optional<ProviderDrainOutcome> Published)
        -> std::shared_ptr<ProviderDrainCoordinatorTestState>
    {
        auto State = std::make_shared<ProviderDrainCoordinatorTestState>(Context.get_executor());
        std::exception_ptr Exception;
        Net::co_spawn(Context, HoldProviderDrain(State, Published),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Context.restart();
        Context.run();
        if (Exception)
            State->Exception = std::move(Exception);
        return State;
    }

    auto ExpectPublishedOutcome(const std::shared_ptr<ProviderDrainCoordinatorTestState>& State,
        const ProviderDrainState ExpectedState, const Prism::Fault::Code ExpectedCause)
        -> void
    {
        EXPECT_FALSE(State->Exception);
        EXPECT_EQ(State->NewOwners, 0U);
        for (const auto& Result : State->JoinResults)
        {
            EXPECT_FALSE(Result.AcquireFailure.has_value());
            ASSERT_TRUE(Result.Outcome.has_value());
            EXPECT_EQ(Result.Outcome->State, ExpectedState);
            EXPECT_EQ(Result.Outcome->Cause.Code, ExpectedCause);
        }
    }

    TEST(ProviderSessionDrainCoordinator, ConcurrentDrainCallsJoinOneDurableAttempt)
    {
        Net::io_context Context;
        const auto State = RunProviderDrainBatch(Context,
            ProviderDrainOutcome::Failed(Prism::Fault::Failure{Prism::Fault::Code::IoError}));

        ExpectPublishedOutcome(State, ProviderDrainState::Failed, Prism::Fault::Code::IoError);
    }

    TEST(ProviderSessionDrainCoordinator, ConcurrentDrainCallsShareRetryableOutcome)
    {
        Net::io_context Context;
        const auto State = RunProviderDrainBatch(Context,
            ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}));

        ExpectPublishedOutcome(State, ProviderDrainState::Retryable, Prism::Fault::Code::WouldBlock);
    }

    TEST(ProviderSessionDrainCoordinator, RepeatedWaiterBatchesObserveOnePublication)
    {
        for (std::size_t Batch = 0U; Batch < 32U; ++Batch)
        {
            Net::io_context Context;
            const auto State = RunProviderDrainBatch(Context,
                ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::Canceled}));
            ExpectPublishedOutcome(State, ProviderDrainState::Retryable, Prism::Fault::Code::Canceled);
        }
    }

    TEST(ProviderSessionDrainCoordinator, OwnerDestructionPublishesRetryableFallback)
    {
        Net::io_context Context;
        const auto State = RunProviderDrainBatch(Context, std::nullopt);

        ExpectPublishedOutcome(State, ProviderDrainState::Retryable, Prism::Fault::Code::Blocked);
    }

    TEST(ProviderDrainOutcome, SeparatesPhysicalRetirementFromRetryableAndDurableFailures)
    {
        using Prism::Protocols::Detail::ClassifyProviderDrainAttempt;

        const auto CanceledRetired =
            ClassifyProviderDrainAttempt(Prism::Fault::Failure{Prism::Fault::Code::Canceled}, true, false);
        EXPECT_EQ(CanceledRetired.State, ProviderDrainState::Retired);

        const auto WouldBlockActive =
            ClassifyProviderDrainAttempt(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}, false, false);
        EXPECT_EQ(WouldBlockActive.State, ProviderDrainState::Retryable);
        EXPECT_EQ(WouldBlockActive.Cause.Code, Prism::Fault::Code::WouldBlock);

        const auto BlockedRetryable =
            ClassifyProviderDrainAttempt(Prism::Fault::Failure{Prism::Fault::Code::Blocked}, false, false);
        EXPECT_EQ(BlockedRetryable.State, ProviderDrainState::Retryable);

        const auto BlockedUnavailable =
            ClassifyProviderDrainAttempt(Prism::Fault::Failure{Prism::Fault::Code::Blocked}, false, true);
        EXPECT_EQ(BlockedUnavailable.State, ProviderDrainState::Failed);
        EXPECT_EQ(BlockedUnavailable.Cause.Code, Prism::Fault::Code::Blocked);

        const auto IoFailureRetired =
            ClassifyProviderDrainAttempt(Prism::Fault::Failure{Prism::Fault::Code::IoError}, true, false);
        EXPECT_EQ(IoFailureRetired.State, ProviderDrainState::Failed);
        EXPECT_EQ(IoFailureRetired.Cause.Code, Prism::Fault::Code::IoError);
    }
} // namespace Prism::Testing
