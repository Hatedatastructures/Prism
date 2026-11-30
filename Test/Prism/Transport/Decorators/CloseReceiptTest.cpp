/** @file CloseReceiptTest.cpp @brief CarrierCloseReceipt 关闭交付与重试回执回归。 */
#include <Prism/Contract/Io/CarrierCloseReceipt.hpp>
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/ProtocolActivity.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Detail/TransmissionControl.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Result = std::expected<void, Prism::Fault::Failure>;
    enum class CloseAction : std::uint8_t
    {
        Succeed,
        ReturnFailure,
        Throw
    };

    struct CloseActionState final
    {
        CloseAction First{CloseAction::Succeed};
        Prism::Fault::Failure Failure{
            Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset))};
        std::atomic<std::size_t> Calls{0};
        std::atomic<bool> Open{true};
    };

    class CloseReceiptProbe final : public Prism::Transmission
    {
    public:
        CloseReceiptProbe(Net::any_io_executor Executor, std::shared_ptr<CloseActionState> State)
            : Prism::Transmission(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }
        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Executor_;
        }
        [[nodiscard]] auto Receipt() const -> std::shared_ptr<Prism::Contract::CarrierCloseReceipt>
        {
            return CloseReceipt();
        }
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }
        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {0, {}});
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {});
        }
        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    protected:
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            const auto Call = State_->Calls.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (Call == 1 && State_->First == CloseAction::ReturnFailure)
                return std::unexpected(State_->Failure);
            if (Call == 1 && State_->First == CloseAction::Throw)
                throw std::runtime_error("close action failed");
            State_->Open.store(false, std::memory_order_release);
            return {};
        }
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<CloseActionState> State_;
    };

    struct GatedRetryState final
    {
        std::atomic<std::size_t> Calls{0};
        std::atomic<bool> Open{true};
        std::promise<void> RetryEntered;
        std::promise<void> ReleaseRetry;
        std::shared_future<void> ReleaseWait;
        std::promise<void> FinalReached;
    };

    /** @brief 第一次 WouldBlock；第二次阻塞；第三次成功，用于双重退休请求。 */
    class GatedRetryProbe final : public Prism::Transmission
    {
    public:
        GatedRetryProbe(Net::any_io_executor Executor, std::shared_ptr<GatedRetryState> State)
            : Prism::Transmission(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Executor_;
        }
        [[nodiscard]] auto Receipt() const -> std::shared_ptr<Prism::Contract::CarrierCloseReceipt>
        {
            return CloseReceipt();
        }

        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {0, {}});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    protected:
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            const auto Call = State_->Calls.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Call == 1U)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            if (Call == 2U)
            {
                State_->RetryEntered.set_value();
                State_->ReleaseWait.wait();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            State_->Open.store(false, std::memory_order_release);
            if (Call == 3U)
                State_->FinalReached.set_value();
            return {};
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<GatedRetryState> State_;
    };

    struct RetryTraversalState final
    {
        std::atomic<std::size_t> Calls{0};
        std::atomic<bool> Retired{false};
        bool ThrowFirst{false};
        std::promise<void> Entered;
        std::promise<void> Release;
        std::shared_future<void> ReleaseWait;
    };

    /** @brief 第一次退休请求阻塞，随后验证并发 Retry 会在同一遍历中重新合并。 */
    class RetryTraversalResource final : public Prism::Executor::ClosingResource
    {
    public:
        explicit RetryTraversalResource(std::shared_ptr<RetryTraversalState> State) : State_(std::move(State))
        {
        }

        auto RequestRetirement() -> void override
        {
            if (State_->Calls.fetch_add(1, std::memory_order_acq_rel) == 0U)
            {
                if (State_->ThrowFirst)
                    throw std::runtime_error("retirement request failed");
                State_->Entered.set_value();
                State_->ReleaseWait.wait();
                return;
            }
            State_->Retired.store(true, std::memory_order_release);
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return State_->Retired.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override
        {
            return false;
        }

    private:
        std::shared_ptr<RetryTraversalState> State_;
    };

    class CountingProgressObserver final : public Prism::Executor::ClosingProgressObserver
    {
    public:
        auto OnProgress(std::uint64_t) noexcept -> void override
        {
            Calls.fetch_add(1U, std::memory_order_relaxed);
        }

        std::atomic<std::size_t> Calls{0};
    };

    struct CloseReceiptWait final
    {
        std::optional<Result> Value;
        std::exception_ptr Exception;
        std::size_t Completions{0};
    };

    auto StartCloseReceiptWaiter(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::CarrierCloseReceipt> Receipt, CloseReceiptWait& Wait) -> void
    {
        Net::co_spawn(Io, Receipt->AwaitCloseDispatch(),
            [&Wait](std::exception_ptr Error, Result Value)
            {
                ++Wait.Completions;
                Wait.Exception = std::move(Error);
                Wait.Value.emplace(std::move(Value));
            });
    }

    auto AwaitCloseReceiptNow(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::CarrierCloseReceipt> Receipt) -> CloseReceiptWait
    {
        CloseReceiptWait Wait;
        Io.restart();
        StartCloseReceiptWaiter(Io, std::move(Receipt), Wait);
        Io.run();
        return Wait;
    }

    auto VerifyRejectedCloseReceipt(Prism::Fault::Failure Expected) -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<CloseActionState>();
        auto Carrier = std::make_shared<CloseReceiptProbe>(Io.get_executor(), State);
        Carrier->Activity()->Seal();
        const auto Closed = Carrier->Close();
        ASSERT_FALSE(Closed);
        EXPECT_EQ(Closed.error().Code, Expected.Code);
        CloseReceiptWait Wait;
        Net::io_context WaitIo;
        Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);
        EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 0U);
    }

    auto VerifyFailedCloseReceipt(CloseAction First, Prism::Fault::Failure Expected) -> void
    {
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        auto State = std::make_shared<CloseActionState>();
        State->First = First;
        State->Failure = Expected;
        auto Carrier = std::make_shared<CloseReceiptProbe>(Context->Io.get_executor(), State);
        const auto Closed = Carrier->Close();
        ASSERT_TRUE(Closed);
        // 失败关闭按设计保留 owner 和预约供显式重试，run() 会等待该保留工作；
        // 这里只驱动已投递的关闭交付，再验证首因回执。
        Context->Io.poll();

        Net::io_context WaitIo;
        auto Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_EQ(Wait.Exception, nullptr);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);

        auto Owner =
            std::dynamic_pointer_cast<Prism::Transport::Detail::TransmissionControlOwner>(Carrier->Receipt());
        ASSERT_TRUE(Owner);
        Context->Io.restart();
        Storage->Retry();
        while (Owner->CloseAttempt.load(std::memory_order_acquire) ==
                Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptPhase::Terminal &&
            Context->Io.poll_one() != 0U)
        {
        }
        EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
            Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptPhase::Accepted);
        CloseReceiptWait RetryWait;
        Net::io_context RetryIo;
        StartCloseReceiptWaiter(RetryIo, Carrier->Receipt(), RetryWait);
        ASSERT_EQ(RetryIo.poll_one(), 1U);
        EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 1U);
        Context->Io.run();
        RetryIo.run();
        EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 2U);
        ASSERT_EQ(RetryWait.Completions, 1U);
        ASSERT_TRUE(RetryWait.Value.has_value());
        ASSERT_FALSE(*RetryWait.Value);
        EXPECT_EQ(RetryWait.Value->error().Code, Expected.Code);
        EXPECT_EQ(RetryWait.Value->error().Native, Expected.Native);
        Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);
        EXPECT_EQ(Storage->Pending(), 0U);
    }
} // namespace

TEST(CarrierCloseReceipt, IdleReceiptIsImmediateAndTerminalFailureBroadcasts)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Owner =
        std::make_shared<Prism::Transport::Detail::TransmissionControlOwner>(Io.get_executor(), Activity);
    std::shared_ptr<Prism::Contract::CarrierCloseReceipt> Receipt = Owner;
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
    CloseReceiptProbe StackCarrier(Io.get_executor(), State);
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
        std::make_shared<Prism::Transport::Detail::TransmissionControlOwner>(Io.get_executor(), Activity);
    std::shared_ptr<Prism::Contract::CarrierCloseReceipt> Receipt = Owner;

    const auto FirstGeneration = Owner->BeginCloseAttemptWithGeneration(
        Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptMode::Initial);
    ASSERT_TRUE(FirstGeneration);
    ASSERT_TRUE(Owner->MarkCloseAttemptAccepted(*FirstGeneration));
    ASSERT_TRUE(Owner->CompleteCloseAttempt(*FirstGeneration, {Prism::Fault::Code::WouldBlock}));

    Net::io_context WaitIo;
    const auto First = AwaitCloseReceiptNow(WaitIo, Receipt);
    ASSERT_TRUE(First.Value.has_value());
    ASSERT_FALSE(*First.Value);
    EXPECT_EQ(First.Value->error().Code, Prism::Fault::Code::WouldBlock);

    const auto RetryGeneration = Owner->BeginCloseAttemptWithGeneration(
        Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptMode::Retry);
    ASSERT_TRUE(RetryGeneration);
    EXPECT_GT(*RetryGeneration, *FirstGeneration);
    EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
        Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptPhase::Posting);

    EXPECT_FALSE(Owner->CompleteCloseAttempt(*FirstGeneration,
        Prism::Fault::FromNative(std::make_error_code(std::errc::io_error))));
    EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
        Prism::Transport::Detail::TransmissionControlOwner::CloseAttemptPhase::Posting);
    EXPECT_TRUE(Owner->CompleteCloseAttempt(*RetryGeneration, {}));

    WaitIo.restart();
    const auto Final = AwaitCloseReceiptNow(WaitIo, Receipt);
    ASSERT_TRUE(Final.Value.has_value());
    EXPECT_TRUE(*Final.Value);
}

TEST(CarrierCloseReceipt, ConcurrentStorageRetryMergesIntoActiveTraversal)
{
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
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

TEST(CarrierCloseReceipt, ThrowingRetirementDoesNotWedgeStorage)
{
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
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
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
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
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
    const auto PendingBefore = Storage->Pending();
    auto Context = Prism::Executor::ContextOwner::Create(Storage);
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
    auto Storage = Prism::Executor::ClosingStorage::ProcessStorage();
    const auto RetainedBefore = Storage->Pending();
    auto Context = Prism::Executor::ContextOwner::Create(Storage);
    auto State = std::make_shared<CloseActionState>();
    auto Carrier = std::make_shared<CloseReceiptProbe>(Context->Io.get_executor(), State);
    auto Activity = std::dynamic_pointer_cast<Prism::Transport::Detail::IoActivity>(Carrier->Activity());
    ASSERT_TRUE(Activity);
    auto Owner = std::make_shared<Prism::Transport::Detail::TransmissionControlOwner>(
        Context->Io.get_executor(), Activity);
    ASSERT_TRUE(Owner->BeginCloseAttempt());
    std::shared_ptr<Prism::Contract::CarrierCloseReceipt> Receipt = Owner;
    CloseReceiptWait Wait;
    Net::io_context WaitIo;
    StartCloseReceiptWaiter(WaitIo, Receipt, Wait);
    ASSERT_EQ(WaitIo.poll_one(), 1U);
    EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 1U);

    const auto Submitted =
        Owner->Submit(Carrier, Prism::Transport::Detail::TransmissionControlOwner::CloseFlag);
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
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
    auto Context = Prism::Executor::ContextOwner::Create(Storage);
    auto State = std::make_shared<CloseActionState>();
    auto Carrier = std::make_shared<CloseReceiptProbe>(Context->Io.get_executor(), State);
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
