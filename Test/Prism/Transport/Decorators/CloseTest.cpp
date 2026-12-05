/** @file CloseTest.cpp @brief CarrierCloseReceipt 关闭交付与重试回执回归。 */
#include "CloseCase.hpp"

TEST(CarrierCloseReceipt, IdleReceiptIsImmediateAndTerminalFailureBroadcasts)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Owner =
        std::make_shared<Prism::Transport::Detail::IoControl>(Io.get_executor(), Activity);
    std::shared_ptr<Prism::Contract::CarrClsAck> Receipt = Owner;
    const auto Idle = AwaitCloseReceiptNow(Io, Receipt);
    ASSERT_EQ(Idle.Completions, 1U);
    ASSERT_TRUE(Idle.Value.has_value());
    EXPECT_TRUE(*Idle.Value);

    Io.restart();
    ASSERT_TRUE(Owner->BeginCloseAttempt());
    CloseReceiptWait First, Second, Late;
    StartCloseReceiptWaiter(Io, Receipt, First);
    ASSERT_EQ(Io.poll_one(), 1U);
    EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 1U);
    StartCloseReceiptWaiter(Io, Receipt, Second);
    ASSERT_EQ(Io.poll_one(), 1U);
    EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 2U);

    const auto Native = std::make_error_code(std::errc::connection_reset);
    Owner->CompleteCloseAttempt(Prism::Fault::FromNative(Native));
    Owner->CompleteCloseAttempt({Prism::Fault::Code::Blocked});
    Io.run();
    for (const auto* Wait : std::array{&First, &Second})
    {
        ASSERT_EQ(Wait->Completions, 1U);
        ASSERT_EQ(Wait->Exception, nullptr);
        ASSERT_TRUE(Wait->Value.has_value());
        ASSERT_FALSE(*Wait->Value);
        EXPECT_EQ(Wait->Value->error().Native, Native);
    }

    Late = AwaitCloseReceiptNow(Io, Receipt);
    ASSERT_EQ(Late.Completions, 1U);
    ASSERT_TRUE(Late.Value.has_value());
    ASSERT_FALSE(*Late.Value);
    EXPECT_EQ(Late.Value->error().Native, Native);
}

TEST(CarrierCloseReceipt, SynchronousCloseRejectionsAreSticky)
{
    const Prism::Fault::Failure NoOwner{Prism::Fault::Code::InvalidArgument};
    VerifyRejectedCloseReceipt({Prism::Fault::Code::Canceled});

    Net::io_context Io;
    auto State = std::make_shared<CloseActionState>();
    CloseProbe StackCarrier(Io.get_executor(), State);
    const auto Rejected = StackCarrier.Close();
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, NoOwner.Code);
    Net::io_context WaitIo;
    const auto Wait = AwaitCloseReceiptNow(WaitIo, StackCarrier.Receipt());
    ASSERT_EQ(Wait.Completions, 1U);
    ASSERT_TRUE(Wait.Value.has_value());
    ASSERT_FALSE(*Wait.Value);
    EXPECT_EQ(Wait.Value->error().Code, NoOwner.Code);
    EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 0U);
}

TEST(CarrierCloseReceipt, RetryGenerationRejectsStaleCompletionWithoutPublishingIdle)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Owner =
        std::make_shared<Prism::Transport::Detail::IoControl>(Io.get_executor(), Activity);
    std::shared_ptr<Prism::Contract::CarrClsAck> Receipt = Owner;

    const auto FirstGeneration = Owner->BeginCloseAttemptWithGeneration(
        Prism::Transport::Detail::IoControl::CloseAttemptMode::Initial);
    ASSERT_TRUE(FirstGeneration);
    ASSERT_TRUE(Owner->MarkCloseAttemptAccepted(*FirstGeneration));
    ASSERT_TRUE(Owner->CompleteCloseAttempt(*FirstGeneration, {Prism::Fault::Code::WouldBlock}));

    Net::io_context WaitIo;
    const auto First = AwaitCloseReceiptNow(WaitIo, Receipt);
    ASSERT_TRUE(First.Value.has_value());
    ASSERT_FALSE(*First.Value);
    EXPECT_EQ(First.Value->error().Code, Prism::Fault::Code::WouldBlock);

    const auto RetryGeneration = Owner->BeginCloseAttemptWithGeneration(
        Prism::Transport::Detail::IoControl::CloseAttemptMode::Retry);
    ASSERT_TRUE(RetryGeneration);
    EXPECT_GT(*RetryGeneration, *FirstGeneration);
    EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
        Prism::Transport::Detail::IoControl::CloseAttemptPhase::Posting);

    EXPECT_FALSE(Owner->CompleteCloseAttempt(*FirstGeneration,
        Prism::Fault::FromNative(std::make_error_code(std::errc::io_error))));
    EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
        Prism::Transport::Detail::IoControl::CloseAttemptPhase::Posting);
    EXPECT_TRUE(Owner->CompleteCloseAttempt(*RetryGeneration, {}));

    WaitIo.restart();
    const auto Final = AwaitCloseReceiptNow(WaitIo, Receipt);
    ASSERT_TRUE(Final.Value.has_value());
    EXPECT_TRUE(*Final.Value);
}

TEST(CarrierCloseReceipt, ConcurrentStorageRetryMergesIntoActiveTraversal)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto State = std::make_shared<RetryTraversalState>();
    State->ReleaseWait = State->Release.get_future().share();
    auto Resource = std::make_shared<RetryTraversalResource>(State);
    Storage->Retain(Resource);

    auto Entered = State->Entered.get_future();
    std::thread RetryThread([&] { Storage->Retry(); });
    const auto EnteredStatus = Entered.wait_for(std::chrono::seconds(5));
    if (EnteredStatus == std::future_status::ready)
        Storage->Retry();
    State->Release.set_value();
    RetryThread.join();

    EXPECT_EQ(EnteredStatus, std::future_status::ready);
    EXPECT_GE(State->Calls.load(std::memory_order_acquire), 2U);
    Storage->Collect();
    EXPECT_EQ(Storage->Pending(), 0U);
}

TEST(CarrierCloseReceipt, FullRetryIsPreservedDuringDependentTraversal)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Deferred = std::make_shared<ReentrantRetryResource>(*Storage, true, false);
    auto Trigger = std::make_shared<ReentrantRetryResource>(*Storage, false, false);
    Storage->Retain(Deferred);
    Storage->Retain(Trigger);
    Storage->RetryDependents();
    EXPECT_EQ(Trigger->Calls, 1U);
    EXPECT_EQ(Deferred->Calls, 1U);
    EXPECT_EQ(Storage->Pending(), 0U);
}

TEST(CarrierCloseReceipt, RetryRequestedDuringCollectIsServiced)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Resource = std::make_shared<ReentrantRetryResource>(*Storage, true, true);
    Storage->Retain(Resource);
    Storage->Collect();
    EXPECT_FALSE(Resource->Failed_);
    EXPECT_EQ(Resource->Calls, 1U);
    EXPECT_EQ(Storage->Pending(), 0U);
}

TEST(CarrierCloseReceipt, PendingTraversalDoesNotMissOwnerDuringCollection)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto ActiveState = std::make_shared<RetryTraversalState>();
    auto Active = std::make_shared<RetryTraversalResource>(ActiveState);
    Storage->Retain(Active);
    std::promise<void> Release;
    auto Gate = std::make_shared<PendingTraversalGate>();
    Gate->Release = Release.get_future().share();
    auto Retired = std::make_shared<PendingTraversalRetired>(Gate);
    std::weak_ptr<PendingTraversalRetired> RetiredObserver = Retired;
    Storage->Retain(Retired);
    auto Entered = Gate->Entered.get_future();
    bool Pending = false;
    std::thread Reader([&] { Pending = Storage->HasPendingExcept(nullptr); });
    const auto Status = Entered.wait_for(std::chrono::seconds(5));
    if (Status == std::future_status::ready)
    {
        Storage->Collect();
        Retired.reset();
    }
    Release.set_value();
    Reader.join();
    EXPECT_EQ(Status, std::future_status::ready);
    EXPECT_TRUE(Pending);
    EXPECT_TRUE(RetiredObserver.expired());
    EXPECT_EQ(Storage->Pending(), 1U);
}

TEST(CarrierCloseReceipt, ThrowingRetirementDoesNotWedgeStorage)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto State = std::make_shared<RetryTraversalState>();
    State->ThrowFirst = true;
    auto Resource = std::make_shared<RetryTraversalResource>(State);
    auto Progress = std::make_shared<CountingProgressObserver>();
    Storage->ObserveProgress(Progress);
    Storage->Retain(Resource);
    Progress->Calls.store(0, std::memory_order_relaxed);

    EXPECT_THROW(Storage->Retry(), std::runtime_error);
    EXPECT_EQ(Progress->Calls.load(std::memory_order_relaxed), 0U);
    Storage->Collect();
    EXPECT_EQ(Storage->Pending(), PendingBefore + 1U);

    EXPECT_NO_THROW(Storage->Retry());
    EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 2U);
    EXPECT_TRUE(Resource->IsRetired());
    EXPECT_EQ(Progress->Calls.load(std::memory_order_relaxed), 1U);
    Storage->Collect();
    EXPECT_EQ(Storage->Pending(), PendingBefore);
}

TEST(CarrierCloseReceipt, ThrowingRetirementDoesNotStarveLaterOwners)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto LaterState = std::make_shared<RetryTraversalState>();
    auto LaterReady = std::make_shared<std::promise<void>>();
    LaterState->ReleaseWait = LaterReady->get_future().share();
    auto Later = std::make_shared<RetryTraversalResource>(LaterState);
    Storage->Retain(Later);
    LaterReady->set_value();

    auto ThrowingState = std::make_shared<RetryTraversalState>();
    ThrowingState->ThrowFirst = true;
    auto Throwing = std::make_shared<RetryTraversalResource>(ThrowingState);
    Storage->Retain(Throwing);

    EXPECT_THROW(Storage->Retry(), std::runtime_error);
    EXPECT_EQ(ThrowingState->Calls.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(LaterState->Calls.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(LaterState->Entered.get_future().wait_for(std::chrono::seconds(0)), std::future_status::ready);
}

TEST(CarrierCloseReceipt, ConcurrentStorageRetryIsNotLostBehindInflightRetry)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
    auto State = std::make_shared<GatedRetryState>();
    State->ReleaseWait = State->ReleaseRetry.get_future().share();
    auto Carrier = std::make_shared<GatedRetryProbe>(Context->Io.get_executor(), State);

    ASSERT_TRUE(Carrier->Close());
    auto ExecutorWork = Net::make_work_guard(Context->Io);
    std::thread ExecutorThread([&] { Context->Io.run(); });

    Net::io_context WaitIo;
    const auto First = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
    EXPECT_TRUE(First.Value.has_value());
    if (First.Value && *First.Value)
        ADD_FAILURE() << "first close unexpectedly succeeded";
    else if (First.Value)
        EXPECT_EQ(First.Value->error().Code, Prism::Fault::Code::WouldBlock);
    if (!First.Value)
    {
        State->ReleaseRetry.set_value();
        ExecutorWork.reset();
        ExecutorThread.join();
        return;
    }

    auto RetryEntered = State->RetryEntered.get_future();
    auto FinalReached = State->FinalReached.get_future();
    Storage->Retry();
    const auto EnteredStatus = RetryEntered.wait_for(std::chrono::seconds(5));
    if (EnteredStatus != std::future_status::ready)
        State->ReleaseRetry.set_value();
    EXPECT_EQ(EnteredStatus, std::future_status::ready);
    if (EnteredStatus == std::future_status::ready)
    {
        Storage->Retry();
        State->ReleaseRetry.set_value();
    }

    const auto FinalStatus = FinalReached.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(FinalStatus, std::future_status::ready);
    if (FinalStatus == std::future_status::ready)
    {
        WaitIo.restart();
        const auto Final = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        EXPECT_TRUE(Final.Value.has_value());
        if (Final.Value)
            EXPECT_TRUE(*Final.Value);
    }

    ExecutorWork.reset();
    ExecutorThread.join();
    Carrier.reset();
    Storage->Collect();
    EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 3U);
    EXPECT_FALSE(State->Open.load(std::memory_order_acquire));
    EXPECT_EQ(Storage->Pending(), PendingBefore);
}

TEST(CarrierCloseReceipt, NativeCloseFailureRemainsFirstAfterSuccessfulRetry)
{
    const auto Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset));
    VerifyFailedCloseReceipt(CloseAction::ReturnFailure, Failure);
}

TEST(CarrierCloseReceipt, ThrownCloseActionPublishesBlockedAndRemainsSticky)
{
    VerifyFailedCloseReceipt(CloseAction::Throw, {Prism::Fault::Code::Blocked});
}

TEST(CarrierCloseReceipt, AcceptedQuarantinedDeliveryWakesPendingWaiter)
{
    // quarantine 是进程终态保留；使用终态 storage，避免测试结束时析构真实保留的 executor owner。
    auto Storage = Prism::Executor::CloseStore::ProcessStorage();
    const auto RetainedBefore = Storage->Pending();
    auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
    auto State = std::make_shared<CloseActionState>();
    auto Carrier = std::make_shared<CloseProbe>(Context->Io.get_executor(), State);
    auto Activity = std::dynamic_pointer_cast<Prism::Transport::Detail::IoActivity>(Carrier->Activity());
    ASSERT_TRUE(Activity);
    auto Owner = std::make_shared<Prism::Transport::Detail::IoControl>(
        Context->Io.get_executor(), Activity);
    ASSERT_TRUE(Owner->BeginCloseAttempt());
    std::shared_ptr<Prism::Contract::CarrClsAck> Receipt = Owner;
    CloseReceiptWait Wait;
    Net::io_context WaitIo;
    StartCloseReceiptWaiter(WaitIo, Receipt, Wait);
    ASSERT_EQ(WaitIo.poll_one(), 1U);
    EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 1U);

    const auto Submitted =
        Owner->Submit(Carrier, Prism::Transport::Detail::IoControl::CloseFlag);
    ASSERT_TRUE(Submitted);
    Owner->Reclaimer->Quarantine();
    // quarantine 后动作被隔离、owner 按设计保留；只排空当前就绪隔离动作。
    Context->Io.poll();
    WaitIo.run();
    ASSERT_EQ(Wait.Completions, 1U);
    ASSERT_TRUE(Wait.Value.has_value());
    ASSERT_FALSE(*Wait.Value);
    EXPECT_EQ(Wait.Value->error().Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Storage->Pending(), RetainedBefore + 2U);
    EXPECT_TRUE(Storage->IsSealed());
}

TEST(CarrierCloseReceipt, AcceptedCloseWaitsForResumedExecutor)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
    auto State = std::make_shared<CloseActionState>();
    auto Carrier = std::make_shared<CloseProbe>(Context->Io.get_executor(), State);
    ASSERT_TRUE(Carrier->Close());
    Context->Io.stop();

    Net::io_context WaitIo;
    CloseReceiptWait Wait;
    StartCloseReceiptWaiter(WaitIo, Carrier->Receipt(), Wait);
    ASSERT_EQ(WaitIo.poll_one(), 1U);
    EXPECT_EQ(Wait.Completions, 0U);

    Context->Io.restart();
    Context->Io.run();
    WaitIo.run();
    ASSERT_EQ(Wait.Completions, 1U);
    ASSERT_EQ(Wait.Exception, nullptr);
    ASSERT_TRUE(Wait.Value.has_value());
    EXPECT_TRUE(*Wait.Value);
    EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(Storage->Pending(), 0U);
}
