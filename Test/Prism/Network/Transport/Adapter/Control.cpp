/**
 * @file Control.cpp
 * @brief IoTransport 的关闭、取消和控制投递生命周期契约。
 */

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Detail/IoControl.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <thread>
#include <vector>

#include "../Layer/Layer.hpp"

namespace
{
    /** @brief 保存关闭与取消重试的注入参数和观察状态。 */
    struct NativeCloseRetryState final
    {
        std::thread::id ExecutorThread{std::this_thread::get_id()};
        std::weak_ptr<Prism::IoTransport> WeakCarrier;
        std::weak_ptr<Prism::Contract::TransportAction> WeakActivity;
        Prism::Fault::Failure CloseFailure{
            Prism::Fault::FromNative(std::make_error_code(std::errc::io_error))};
        Prism::Fault::Failure CancelFailure{Prism::Fault::Code::Blocked};
        std::atomic<std::size_t> CloseCalls{0};
        std::atomic<std::size_t> CancelCalls{0};
        std::size_t PendingAtFailure{0};
        std::atomic<bool> Open{true};
        std::atomic<bool> WrongThread{false};
        std::atomic<bool> RetryRequested{false};
        std::atomic<bool> RecoveryCompleted{false};
        std::atomic<bool> ObserveRetryCloseReturned{false};
        bool FailFirstClose{true};
        bool FailFirstCancel{false};
        bool FailRetryCancel{false};
        bool BlockActivityOnSecondCancel{false};
        bool BlockFirstClose{false};
        std::size_t FailCancelCall{0};
        std::atomic<bool> ActivityBlocked{false};
        std::promise<void> FirstCloseReturned;
        std::promise<void> RetryCloseReturned;
        std::promise<void> CloseEntered;
        std::promise<void> ReleaseClose;
        std::shared_future<void> ReleaseCloseWait;
        bool CarrierRetainedAtFailure{false};
        bool ActivityRetainedAtFailure{false};
    };

    /** @brief 按场景注入关闭或取消失败，并记录控制交付的执行线程。 */
    class NativeCloseRetryTransmission final : public Prism::IoTransport
    {
    public:
        NativeCloseRetryTransmission(Net::any_io_executor Executor,
            std::shared_ptr<NativeCloseRetryState> State)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto Control() const
            -> std::shared_ptr<Prism::Transport::Detail::IoControl>
        {
            return std::dynamic_pointer_cast<Prism::Transport::Detail::IoControl>(CloseReceipt());
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                {0, {Prism::Fault::Code::Canceled}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (State_->ExecutorThread != std::this_thread::get_id())
                State_->WrongThread.store(true, std::memory_order_release);
            const auto CloseCall = State_->CloseCalls.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (State_->BlockFirstClose && CloseCall == 1)
            {
                State_->CloseEntered.set_value();
                State_->ReleaseCloseWait.wait();
            }
            if (CloseCall == 1)
            {
                if (State_->FailFirstClose)
                {
                    NotifyCloseReturned();
                    return std::unexpected(State_->CloseFailure);
                }
                State_->Open.store(false, std::memory_order_release);
                State_->RecoveryCompleted.store(true, std::memory_order_release);
                NotifyCloseReturned();
                return {};
            }
            State_->Open.store(false, std::memory_order_release);
            State_->RecoveryCompleted.store(true, std::memory_order_release);
            if (CloseCall == 2 && State_->ObserveRetryCloseReturned.load(std::memory_order_acquire))
                NotifyRetryCloseReturned();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (State_->ExecutorThread != std::this_thread::get_id())
                State_->WrongThread.store(true, std::memory_order_release);
            const auto CancelCall = State_->CancelCalls.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (State_->BlockActivityOnSecondCancel && CancelCall == 2)
            {
                if (auto Activity = std::dynamic_pointer_cast<Prism::Transport::Detail::IoActivity>(
                        State_->WeakActivity.lock()))
                {
                    Activity->Block(State_->CancelFailure);
                    State_->ActivityBlocked.store(true, std::memory_order_release);
                }
            }
            if (State_->FailFirstCancel && CancelCall == 1)
                return std::unexpected(State_->CancelFailure);
            if (State_->FailCancelCall != 0U && CancelCall == State_->FailCancelCall)
                return std::unexpected(State_->CancelFailure);
            if (State_->FailRetryCancel && CancelCall == 3)
                return std::unexpected(State_->CancelFailure);
            return {};
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    private:
        /** @brief 向指定 executor 投递首次关闭通知。 */
        auto NotifyCloseReturned()
            -> void
        {
            auto State = State_;
            Net::post(Executor_, [State] { State->FirstCloseReturned.set_value(); });
        }

        /** @brief 向指定 executor 投递重试关闭通知。 */
        auto NotifyRetryCloseReturned()
            -> void
        {
            auto State = State_;
            Net::post(Executor_, [State] { State->RetryCloseReturned.set_value(); });
        }

        Net::any_io_executor Executor_;
        std::shared_ptr<NativeCloseRetryState> State_;
    };
} // namespace

TEST(CoreTransmission, FullCancelCapacityStillDispatchesCloseAndDrains)
{
    Net::io_context Loop;
    auto State = std::make_shared<NativeCloseRetryState>();
    State->FailFirstClose = false;
    auto Transport = std::make_shared<NativeCloseRetryTransmission>(Loop.get_executor(), State);

    std::atomic<std::size_t> Accepted{0};
    std::vector<std::thread> Callers;
    for (std::size_t Index = 0; Index < 8; ++Index)
    {
        Callers.emplace_back(
            [&Transport, &Accepted]
            {
                for (std::size_t Attempt = 0; Attempt < 8; ++Attempt)
                    if (Transport->Cancel())
                        Accepted.fetch_add(1);
            });
    }
    for (auto& Caller : Callers)
        Caller.join();
    ASSERT_EQ(Accepted.load(), 64U);
    const auto Excess = Transport->Cancel();
    ASSERT_FALSE(Excess.has_value());
    EXPECT_EQ(Excess.error().Code, Prism::Fault::Code::ResourceUnavailable);
    ASSERT_TRUE(Transport->Close().has_value());

    Loop.run();
    EXPECT_EQ(State->CancelCalls.load(), 64U);
    EXPECT_EQ(State->CloseCalls.load(), 1U);
    EXPECT_FALSE(State->WrongThread.load());
    const auto Drain = Prism::Testing::DriveDrain(Loop, Transport);
    EXPECT_TRUE(Drain.has_value());
    EXPECT_TRUE(Transport->Activity()->IsRetired());
}

/** @brief 对正式关闭失败保留同一预约，显式重试后核验真实退栈与弱 owner 释放。 */
auto VerifyCloseFailureRetirement(Prism::Fault::Failure Failure)
    -> void
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    State->CloseFailure = Failure;
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    std::weak_ptr<Prism::IoTransport> WeakCarrier = Carrier;
    std::weak_ptr<Prism::Contract::TransportAction> WeakActivity = Carrier->Activity();
    State->WeakCarrier = WeakCarrier;
    State->WeakActivity = WeakActivity;

    const auto CloseResult = Carrier->Close();
    ASSERT_TRUE(CloseResult);
    Net::io_context DrainIo;
    auto ExecutorWork = Net::make_work_guard(Context->Io);
    std::thread ExecutorThread(
        [&]
        {
            State->ExecutorThread = std::this_thread::get_id();
            Context->Io.run();
        });
    const auto FirstDrain = Prism::Testing::DriveDrain(DrainIo, std::move(Carrier));
    ASSERT_FALSE(FirstDrain);
    const auto NativeFailure = Failure.Native;
    EXPECT_EQ(FirstDrain.error().Code, Failure.Code);
    EXPECT_EQ(FirstDrain.error().Native, NativeFailure);
    State->PendingAtFailure = Storage->Pending();
    State->CarrierRetainedAtFailure = !WeakCarrier.expired();
    State->ActivityRetainedAtFailure = !WeakActivity.expired();
    EXPECT_EQ(State->PendingAtFailure, PendingBefore + 2U);
    EXPECT_TRUE(State->CarrierRetainedAtFailure);
    EXPECT_TRUE(State->ActivityRetainedAtFailure);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_TRUE(State->Open.load(std::memory_order_acquire));
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(Context->Fatal->HasFailure());
    auto RetainedCarrier = WeakCarrier.lock();
    EXPECT_TRUE(RetainedCarrier);

    Storage->Retry();
    State->RetryRequested.store(true, std::memory_order_release);
    EXPECT_TRUE(State->RetryRequested.load(std::memory_order_acquire));
    ExecutorWork.reset();
    ExecutorThread.join();
    EXPECT_TRUE(State->RecoveryCompleted.load(std::memory_order_acquire));
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 2U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_EQ(Storage->Pending(), PendingBefore);
    ASSERT_TRUE(RetainedCarrier);
    const auto RecoveredDrain = Prism::Testing::DriveDrain(DrainIo, std::move(RetainedCarrier));
    ASSERT_TRUE(RecoveredDrain);
    Storage->Collect();
    EXPECT_EQ(FirstDrain.error().Native, NativeFailure);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(Context->Fatal->HasFailure());
    EXPECT_EQ(Storage->Pending(), PendingBefore);

    EXPECT_TRUE(WeakCarrier.expired());
    EXPECT_TRUE(WeakActivity.expired());
}

TEST(CoreTransmission, NativeCloseFailureRetiresAfterConfirmedRetry)
{
    VerifyCloseFailureRetirement(Prism::Fault::FromNative(std::make_error_code(std::errc::io_error)));
}

TEST(CoreTransmission, TypedCloseFailureWithoutNativeRetiresAfterConfirmedRetry)
{
    VerifyCloseFailureRetirement({Prism::Fault::Code::Blocked});
}

TEST(CoreTransmission, SuccessfulCloseReleasesPriorCancelFailureWithoutRetry)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    State->FailFirstClose = false;
    State->FailFirstCancel = true;
    State->CancelFailure = {Prism::Fault::Code::Blocked};
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    std::weak_ptr<Prism::IoTransport> WeakCarrier = Carrier;
    std::weak_ptr<Prism::Contract::TransportAction> WeakActivity = Carrier->Activity();
    State->WeakCarrier = WeakCarrier;
    State->WeakActivity = WeakActivity;
    auto CloseReturned = State->FirstCloseReturned.get_future();

    ASSERT_TRUE(Carrier->Cancel());
    ASSERT_TRUE(Carrier->Close());
    auto ExecutorWork = Net::make_work_guard(Context->Io);
    std::thread ExecutorThread(
        [&]
        {
            State->ExecutorThread = std::this_thread::get_id();
            Context->Io.run();
        });
    const auto CloseStatus = CloseReturned.wait_for(std::chrono::seconds(1));
    if (CloseStatus != std::future_status::ready)
    {
        ExecutorWork.reset();
        ExecutorThread.join();
        FAIL() << "关闭处理器未在所属执行器返回";
        return;
    }

    Net::io_context DrainIo;
    const auto DrainResult = Prism::Testing::DriveDrain(DrainIo, std::move(Carrier));
    ASSERT_TRUE(DrainResult);
    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    ExecutorWork.reset();
    ExecutorThread.join();
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(Context->Fatal->HasFailure());
    Storage->Collect();
    EXPECT_EQ(Storage->Pending(), PendingBefore);
    EXPECT_TRUE(WeakCarrier.expired());
    EXPECT_TRUE(WeakActivity.expired());
}

TEST(CoreTransmission, ConcurrentRetirementIsNotLostBehindSuccessfulClose)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    State->FailFirstClose = false;
    State->BlockFirstClose = true;
    State->FailCancelCall = 2;
    State->ReleaseCloseWait = State->ReleaseClose.get_future().share();
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    State->WeakCarrier = Carrier;
    State->WeakActivity = Carrier->Activity();

    ASSERT_TRUE(Carrier->Cancel());
    Context->Io.run();
    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 1U);
    auto Owner = Carrier->Control();
    ASSERT_TRUE(Owner);
    auto* CancelSlot = Owner->FindCommand(0);
    ASSERT_NE(CancelSlot, nullptr);

    Context->Io.restart();
    ASSERT_TRUE(Carrier->Cancel());
    ASSERT_TRUE(Carrier->Close());
    EXPECT_EQ(Owner->FindCommand(0), CancelSlot);
    EXPECT_TRUE(CancelSlot->Used.load(std::memory_order_acquire));

    Context->Io.restart();
    auto ExecutorWork = Net::make_work_guard(Context->Io);
    std::thread ExecutorThread(
        [&]
        {
            State->ExecutorThread = std::this_thread::get_id();
            Context->Io.run();
        });
    const auto CloseStatus = State->CloseEntered.get_future().wait_for(std::chrono::seconds(5));
    if (CloseStatus != std::future_status::ready)
    {
        State->ReleaseClose.set_value();
        ExecutorWork.reset();
        ExecutorThread.join();
        FAIL() << "关闭处理器未进入测试门";
        return;
    }

    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 2U);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(CancelSlot->KnownControlFailure.load(std::memory_order_acquire),
        Prism::Transport::Detail::IoControl::KnownFailurePhase::Recorded);
    EXPECT_TRUE(CancelSlot->Retryable.load(std::memory_order_acquire));
    EXPECT_EQ(CancelSlot->Retry.load(std::memory_order_acquire),
        Prism::Transport::Detail::IoControl::RetryState::Idle);

    Storage->Retry();
    State->ReleaseClose.set_value();
    ExecutorWork.reset();
    ExecutorThread.join();
    Storage->Collect();

    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 3U);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(CancelSlot->Used.load(std::memory_order_acquire));
    EXPECT_EQ(CancelSlot->KnownControlFailure.load(std::memory_order_acquire),
        Prism::Transport::Detail::IoControl::KnownFailurePhase::None);
    EXPECT_FALSE(CancelSlot->Retryable.load(std::memory_order_acquire));
    EXPECT_EQ(Storage->Pending(), PendingBefore);
    EXPECT_TRUE(Owner->IsRetired());
    EXPECT_FALSE(Context->Fatal->HasFailure());
}

TEST(CoreTransmission, RejectedControlDeliveryRemainsOwnedBeforeExecutorRuns)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    std::weak_ptr<Prism::IoTransport> WeakCarrier = Carrier;
    std::weak_ptr<Prism::Contract::TransportAction> WeakActivity = Carrier->Activity();
    Context->Io.stop();

    const auto CloseResult = Carrier->Close();
    ASSERT_FALSE(CloseResult);
    EXPECT_EQ(CloseResult.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Storage->Pending(), PendingBefore + 2U);

    Net::io_context DrainIo;
    const auto Drain = Prism::Testing::DriveDrain(DrainIo, std::move(Carrier));
    ASSERT_FALSE(Drain);
    EXPECT_EQ(Drain.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 0U);
    EXPECT_FALSE(WeakCarrier.expired());
    EXPECT_FALSE(WeakActivity.expired());

    Context->Io.restart();
    Storage->Retry();
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Storage->Pending(), PendingBefore + 2U);
    EXPECT_FALSE(WeakCarrier.expired());
    EXPECT_FALSE(WeakActivity.expired());
    Context->Io.stop();
}

TEST(CoreTransmission, KnownCloseRetryKeepsEarlierReceiptAfterActivityFailure)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    State->CloseFailure = {Prism::Fault::Code::Blocked};
    State->FailFirstCancel = true;
    State->FailRetryCancel = true;
    State->BlockActivityOnSecondCancel = true;
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    std::weak_ptr<Prism::IoTransport> WeakCarrier = Carrier;
    std::weak_ptr<Prism::Contract::TransportAction> WeakActivity = Carrier->Activity();
    State->WeakCarrier = WeakCarrier;
    State->WeakActivity = WeakActivity;
    auto FirstCloseReceipt = State->FirstCloseReturned.get_future();
    auto RetryCloseReceipt = State->RetryCloseReturned.get_future();

    ASSERT_TRUE(Carrier->Cancel());
    ASSERT_TRUE(Carrier->Cancel());
    ASSERT_TRUE(Carrier->Close());
    while (State->CancelCalls.load(std::memory_order_acquire) != 2U ||
        State->CloseCalls.load(std::memory_order_acquire) != 1U ||
        FirstCloseReceipt.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
    {
        if (Context->Io.run_one() == 0)
            break;
    }
    Context->Io.stop();
    EXPECT_EQ(FirstCloseReceipt.wait_for(std::chrono::milliseconds(0)), std::future_status::ready);

    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 2U);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_TRUE(State->ActivityBlocked.load(std::memory_order_acquire));
    EXPECT_FALSE(WeakCarrier.expired());
    EXPECT_FALSE(WeakActivity.expired());

    Net::io_context DrainIo;
    auto FirstDrain = Prism::Testing::DriveDrain(DrainIo, std::move(Carrier));
    ASSERT_FALSE(FirstDrain);
    EXPECT_EQ(FirstDrain.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_FALSE(FirstDrain.error().Native);

    Context->Io.restart();
    State->ObserveRetryCloseReturned.store(true, std::memory_order_release);
    Storage->Retry();
    while (State->CancelCalls.load(std::memory_order_acquire) != 3U ||
        State->CloseCalls.load(std::memory_order_acquire) != 2U ||
        RetryCloseReceipt.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
    {
        if (Context->Io.run_one() == 0)
            break;
    }
    Context->Io.stop();
    EXPECT_EQ(RetryCloseReceipt.wait_for(std::chrono::milliseconds(0)), std::future_status::ready);
    Storage->Collect();

    EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 3U);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 2U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(WeakCarrier.expired());
    EXPECT_FALSE(WeakActivity.expired());
    EXPECT_EQ(Storage->Pending(), PendingBefore + 2U);

    auto RetainedCarrier = WeakCarrier.lock();
    ASSERT_TRUE(RetainedCarrier);
    const auto RetainedDrain = Prism::Testing::DriveDrain(DrainIo, std::move(RetainedCarrier));
    ASSERT_FALSE(RetainedDrain);
    EXPECT_EQ(RetainedDrain.error().Code, Prism::Fault::Code::Blocked);
}

/** @brief 停止时未交付的关闭只在原执行域重启并真实执行后释放实物。 */
TEST(CoreTransmission, StoppedExecutorCloseRetiresOnlyAfterConfirmedDelivery)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto State = std::make_shared<NativeCloseRetryState>();
    State->FailFirstClose = false;
    auto Carrier = std::make_shared<NativeCloseRetryTransmission>(Context->Io.get_executor(), State);
    std::weak_ptr<Prism::IoTransport> WeakCarrier = Carrier;
    std::weak_ptr<Prism::Contract::TransportAction> WeakActivity = Carrier->Activity();
    Context->Io.stop();
    const auto Closed = Carrier->Close();
    ASSERT_FALSE(Closed);
    EXPECT_EQ(Closed.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_FALSE(Closed.error().Native);
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Storage->Pending(), PendingBefore + 2U);
    Carrier.reset();
    EXPECT_FALSE(WeakCarrier.expired());
    EXPECT_FALSE(WeakActivity.expired());

    Context->Io.restart();
    Storage->Retry();
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Storage->Pending(), PendingBefore + 2U);
    Context->Io.run();
    Storage->Collect();
    EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_FALSE(State->WrongThread.load(std::memory_order_acquire));
    EXPECT_FALSE(Context->Fatal->HasFailure());
    EXPECT_EQ(Storage->Pending(), PendingBefore);
    EXPECT_TRUE(WeakCarrier.expired());
    EXPECT_TRUE(WeakActivity.expired());
}
