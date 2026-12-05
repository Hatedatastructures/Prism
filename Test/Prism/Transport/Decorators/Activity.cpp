/** @file Activity.cpp @brief CarrierActivityReceipt 组合器 Drain 与历史错误回归。 */
#include <Prism/Contract/Io/CarrClsAck.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/ProtoAct.hpp>
#include <Prism/Transport/Activity/IoActivity.hpp>
#include <Prism/Transport/ActOwner.hpp>
#include <Prism/Transport/Detail/IoControl.hpp>
#include <Prism/Transport/IoCarrier.hpp>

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

    /** @brief 证明组合器拒绝 Drain 成功但无物理退休回执的成员。 */
    class DrainOnlyActivity final : public Prism::Contract::CarrAct
    {
    public:
        explicit DrainOnlyActivity(Net::any_io_executor Executor, Prism::Fault::Failure Failure = {})
            : Executor_(std::move(Executor)), Failure_(Failure)
        {
        }

        auto Seal() noexcept
            -> void override
        {
            ++SealCalls;
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<Result> override
        {
            ++DrainCalls;
            Seal();
            if (Failure_.Failed())
                co_return std::unexpected(Failure_);
            co_return Result{};
        }

        std::size_t SealCalls{0}, DrainCalls{0};

    private:
        Net::any_io_executor Executor_;
        Prism::Fault::Failure Failure_;
    };

    /** @brief 注入历史结果但不伪造底层 ProtoAct 的物理回执。 */
    class HistoricalActivity final : public Prism::Contract::CarrAct
    {
    public:
        HistoricalActivity(std::shared_ptr<Prism::Protocols::ProtoAct> Inner,
                           Prism::Fault::Failure Failure)
            : Inner_(std::move(Inner)), Failure_(Failure)
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Inner_->IsRetired();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<Result> override
        {
            ++DrainCalls;
            const auto Drained = co_await Inner_->Drain();
            if (Failure_.Failed())
                co_return std::unexpected(Failure_);
            co_return Drained;
        }

        std::size_t DrainCalls{0};

    private:
        std::shared_ptr<Prism::Protocols::ProtoAct> Inner_;
        Prism::Fault::Failure Failure_;
    };

    /**
     * @brief 驱动活动的异步排空并取得完成结果。
     * @param Io 用于驱动排空回调的执行上下文。
     * @param Activity 共享持有的活动对象。
     * @return 排空结果；未收到完成结果时返回 Blocked。
     * @note 调用者须确保上下文不会在完成回调前停止，避免回调继续借用已销毁的局部状态。
     */
    auto Drain(Net::io_context& Io, std::shared_ptr<Prism::Contract::CarrAct> Activity)
        -> Result
    {
        std::optional<Result> Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, Activity->Drain(),
                      [&](std::exception_ptr Error, Result Value)
                      {
                          Exception = std::move(Error);
                          Outcome.emplace(std::move(Value));
                      });
        Io.run();
        EXPECT_EQ(Exception, nullptr);
        EXPECT_TRUE(Outcome.has_value());
        if (!Outcome)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return *Outcome;
    }

    /** @brief 协调多个线程竞争活动槽位并记录结果。 */
    struct ConcurrentSlotRace final
    {
        static constexpr std::size_t Threads = 8U;
        static constexpr std::size_t PerThread = 8U;
        using ActivityType = Prism::Transport::Detail::IoActivity;
        std::shared_ptr<ActivityType> Activity;
        std::shared_ptr<void> Carrier;
        std::latch Start{1};
        std::latch Ready{Threads};
        std::latch Release{1};
        std::atomic<std::size_t> Acquired{0};
        std::atomic<std::size_t> Failed{0};
    };

    /**
     * @brief 并发申请活动槽，等待统一放行后归还已取得的槽。
     * @param Race 借用的竞态状态，须在线程退出前保持有效。
     */
    auto AcquireConcurrentSlots(ConcurrentSlotRace* Race)
        -> void
    {
        std::vector<ConcurrentSlotRace::ActivityType::Operation> Operations;
        Operations.reserve(ConcurrentSlotRace::PerThread);
        Race->Start.wait();
        for (std::size_t Index = 0; Index < ConcurrentSlotRace::PerThread; ++Index)
        {
            auto Result = Race->Activity->TryAcquire(Race->Carrier);
            if (!Result)
            {
                ++Race->Failed;
                continue;
            }
            Operations.push_back(std::move(*Result));
            ++Race->Acquired;
        }
        Race->Ready.count_down();
        Race->Release.wait();
        for (auto& Operation : Operations)
            Operation.Returned();
    }
} // namespace

TEST(CarrierActivityReceipt, ConcurrentSlotAllocationPreservesCloseAndRetirement)
{
    Net::io_context Io;
    for (std::size_t Round = 0; Round < 4U; ++Round)
    {
        ConcurrentSlotRace Race;
        Race.Activity = std::make_shared<ConcurrentSlotRace::ActivityType>(
            Io.get_executor(), ConcurrentSlotRace::ActivityType::RetirementPolicy::OperationsDrained);
        Race.Carrier = std::make_shared<int>(1);
        std::vector<std::thread> Threads;
        for (std::size_t Index = 0; Index < ConcurrentSlotRace::Threads; ++Index)
            Threads.emplace_back(AcquireConcurrentSlots, &Race);
        Race.Start.count_down();
        Race.Ready.wait();
        bool ControlReady = false;
        bool CloseReady = false;
        {
            auto Control = Race.Activity->TryAcquireControl(Race.Carrier);
            auto Close = Race.Activity->TryAcquireCloseControl(Race.Carrier);
            ControlReady = Control.has_value();
            CloseReady = Close.has_value();
            if (Control)
                Control->Returned();
            if (Close)
                Close->Returned();
        }
        Race.Release.count_down();
        for (auto& Thread : Threads)
            Thread.join();
        EXPECT_EQ(Race.Acquired.load(), ConcurrentSlotRace::Threads * ConcurrentSlotRace::PerThread);
        EXPECT_EQ(Race.Failed.load(), 0U);
        EXPECT_TRUE(ControlReady);
        EXPECT_TRUE(CloseReady);
        Io.run();
        Io.restart();
        Race.Activity->Seal();
        EXPECT_TRUE(Drain(Io, Race.Activity));
        EXPECT_TRUE(Race.Activity->IsRetired());
    }
}

TEST(CarrierActivityReceipt, GroupDrainsAllChildrenAndPreservesHistoricalNativeFailure)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    auto ParentRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto ChildRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto LastRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto Reservation = ChildRun->TryBegin();
    ASSERT_TRUE(Reservation);
    auto Parent = std::make_shared<HistoricalActivity>(ParentRun, Prism::Fault::FromNative(Native));
    auto Child = std::make_shared<HistoricalActivity>(ChildRun, Prism::Fault::Failure{});
    auto Last = std::make_shared<HistoricalActivity>(LastRun, Prism::Fault::Failure{});
    auto Group = Prism::Transport::MakeActivityGroup(
        Parent, std::vector<std::shared_ptr<Prism::Contract::CarrAct>>{Child, Last});
    Group->Seal();
    EXPECT_FALSE(Group->IsRetired());
    Reservation->Complete();
    const auto Outcome = Drain(Io, Group);
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Native, Native);
    EXPECT_EQ(Parent->DrainCalls, 1U);
    EXPECT_EQ(Child->DrainCalls, 1U);
    EXPECT_EQ(Last->DrainCalls, 1U);
    EXPECT_TRUE(Group->IsRetired());
}

TEST(CarrierActivityReceipt, UnknownChildBlocksRetirementAndRemainingChildStillDrains)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::broken_pipe);
    auto ParentRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto ChildRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto LastRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    ChildRun->Block();
    auto Parent = std::make_shared<HistoricalActivity>(ParentRun, Prism::Fault::FromNative(Native));
    auto Child = std::make_shared<HistoricalActivity>(ChildRun, Prism::Fault::Failure{});
    auto Last = std::make_shared<HistoricalActivity>(LastRun, Prism::Fault::Failure{});
    auto Group = Prism::Transport::MakeActivityGroup(
        Parent, std::vector<std::shared_ptr<Prism::Contract::CarrAct>>{Child, Last});
    const auto Outcome = Drain(Io, Group);
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Native, Native);
    EXPECT_FALSE(Group->IsRetired());
    EXPECT_EQ(Last->DrainCalls, 1U);
    EXPECT_TRUE(Last->IsRetired());
}

/** @brief 组合Drain不能把成员缺少的物理退休回执折叠为成功。 */
TEST(CarrierActivityReceipt, GroupDrainRejectsSuccessWithoutRetirement)
{
    Net::io_context Io;
    auto Parent = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto Child = std::make_shared<DrainOnlyActivity>(Io.get_executor());
    auto Group = Prism::Transport::MakeActivityGroup(
        Parent, std::vector<std::shared_ptr<Prism::Contract::CarrAct>>{Child});
    const auto Outcome = Drain(Io, Group);
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_FALSE(Group->IsRetired());
}

/** @brief 未退休的 Parent 仍可启动子 I/O，Group 必须先保留 Child 准入。 */
TEST(CarrierActivityReceipt, ParentWithoutRetirementKeepsChildrenUnsealed)
{
    Net::io_context Io;
    auto Parent = std::make_shared<DrainOnlyActivity>(Io.get_executor());
    auto Child = std::make_shared<DrainOnlyActivity>(Io.get_executor());
    auto Group = Prism::Transport::MakeActivityGroup(
        Parent, std::vector<std::shared_ptr<Prism::Contract::CarrAct>>{Child});
    const auto Outcome = Drain(Io, Group);
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(Parent->DrainCalls, 1U);
    EXPECT_EQ(Child->SealCalls, 0U);
    EXPECT_EQ(Child->DrainCalls, 0U);
}

/** @brief Parent 未退休且报告首因时保留该错误，并让 Child 继续准入。 */
TEST(CarrierActivityReceipt, ParentFailureWithoutRetirementPreservesCause)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_aborted);
    auto Parent = std::make_shared<DrainOnlyActivity>(Io.get_executor(), Prism::Fault::FromNative(Native));
    auto Child = std::make_shared<DrainOnlyActivity>(Io.get_executor());
    auto Group = Prism::Transport::MakeActivityGroup(
        Parent, std::vector<std::shared_ptr<Prism::Contract::CarrAct>>{Child});
    const auto Outcome = Drain(Io, Group);
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Native, Native);
    EXPECT_EQ(Child->SealCalls, 0U);
    EXPECT_EQ(Child->DrainCalls, 0U);
}

TEST(CarrierActivityReceipt, ForwardedCloseDrainsChildDespiteHistoricalParentFailure)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_aborted);
    auto ParentRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto ChildRun = std::make_shared<Prism::Protocols::ProtoAct>(Io.get_executor());
    auto Parent = std::make_shared<HistoricalActivity>(ParentRun, Prism::Fault::FromNative(Native));
    auto Child = std::make_shared<HistoricalActivity>(ChildRun, Prism::Fault::Failure{});
    Prism::Transport::ActOwner Forward(Parent, Child);
    Forward.RequireChildDrain();
    const auto Outcome = Drain(Io, Forward.Activity());
    ASSERT_FALSE(Outcome);
    EXPECT_EQ(Outcome.error().Native, Native);
    EXPECT_EQ(Child->DrainCalls, 1U);
    EXPECT_TRUE(Forward.Activity()->IsRetired());
}

/** @brief 已受理的关闭尚未交付时，成功 Drain 必须等待关闭回执。 */
TEST(CarrierActivityReceipt, AcceptedCloseWaitsForDeliveryBeforeSuccessfulDrain)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    Activity->RecordCloseAccepted();
    Activity->Seal();
    std::optional<Result> Outcome;
    std::exception_ptr Exception;
    bool RetiredAtReturn = false;
    Net::co_spawn(Io, Activity->Drain(),
                  [&](std::exception_ptr Error, Result Value)
                  {
                      Exception = std::move(Error);
                      Outcome.emplace(std::move(Value));
                      RetiredAtReturn = Activity->IsRetired();
                  });
    ASSERT_EQ(Io.run_one(), 1U);
    EXPECT_FALSE(Outcome.has_value());
    EXPECT_FALSE(Activity->IsRetired());
    Activity->RecordCloseDelivered();
    Io.run();
    EXPECT_EQ(Exception, nullptr);
    ASSERT_TRUE(Outcome.has_value());
    EXPECT_TRUE(*Outcome);
    EXPECT_TRUE(RetiredAtReturn);
}

/** @brief 只排空借用层操作时，不要求它执行或等待底层关闭。 */
TEST(CarrierActivityReceipt, DrainWithoutCloseRequestDoesNotWaitForCloseReceipt)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    Activity->Seal();
    const auto Outcome = Drain(Io, Activity);
    ASSERT_TRUE(Outcome);
    EXPECT_FALSE(Activity->IsRetired());
}

/** @brief 移交停止普通预约，同时等待已有回调退栈并保留最终关闭槽。 */
TEST(CarrierActivityReceipt, TransferSealKeepsCloseAdmissionAndWaitsForReturn)
{
    Net::io_context Io;
    using ActivityType = Prism::Transport::Detail::IoActivity;
    auto Activity = std::make_shared<ActivityType>(Io.get_executor());
    auto Carrier = std::make_shared<int>(1);
    auto Acquired = Activity->TryAcquire(Carrier);
    ASSERT_TRUE(Acquired);
    std::optional<ActivityType::Operation> Operation{std::move(*Acquired)};
    ASSERT_TRUE(Activity->SealForTransfer());
    const auto Rejected = Activity->TryAcquire(Carrier);
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::Canceled);
    auto CloseAcquired = Activity->TryAcquireCloseControl(Carrier);
    ASSERT_TRUE(CloseAcquired);
    EXPECT_FALSE(Activity->CommitTransfer());
    std::optional<ActivityType::Operation> Close{std::move(*CloseAcquired)};
    std::optional<Result> Outcome;
    std::exception_ptr Exception;
    Net::co_spawn(Io, Activity->DrainForTransfer(),
                  [&](std::exception_ptr Error, Result Value)
                  {
                      Exception = std::move(Error);
                      Outcome.emplace(std::move(Value));
                  });
    Net::post(Io,
              [&]
              {
                  EXPECT_FALSE(Outcome.has_value());
                  Operation->Returned();
                  Operation.reset();
                  Close->Returned();
                  Close.reset();
              });
    Io.run();
    EXPECT_EQ(Exception, nullptr);
    ASSERT_TRUE(Outcome.has_value());
    EXPECT_TRUE(*Outcome);
}

/** @brief 已提交移交后仍允许最终关闭，但不能再次开放普通 I/O。 */
TEST(CarrierActivityReceipt, TransferCommitKeepsCloseAdmission)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Carrier = std::make_shared<int>(1);
    ASSERT_TRUE(Activity->SealForTransfer());
    ASSERT_TRUE(Activity->CommitTransfer());
    EXPECT_FALSE(Activity->TryAcquire(Carrier));
    {
        auto Close = Activity->TryAcquireCloseControl(Carrier);
        ASSERT_TRUE(Close);
        Close->Returned();
    }
    Io.run();
}

/** @brief TLS操作活动等全部预约退栈即可退休，不需要伪造底层关闭回执。 */
TEST(CarrierActivityReceipt, OperationsDrainedActivityWaitsForOperationsAndRetires)
{
    Net::io_context Io;
    using ActivityType = Prism::Transport::Detail::IoActivity;
    auto Activity =
        std::make_shared<ActivityType>(Io.get_executor(), ActivityType::RetirementPolicy::OperationsDrained);
    auto Acquired = Activity->TryAcquire(std::make_shared<int>(1));
    ASSERT_TRUE(Acquired);
    std::optional<ActivityType::Operation> Operation{std::move(*Acquired)};
    Activity->Seal();
    std::optional<Result> Outcome;
    std::exception_ptr Exception;
    Net::co_spawn(Io, Activity->Drain(),
                  [&](std::exception_ptr Error, Result Value)
                  {
                      Exception = std::move(Error);
                      Outcome.emplace(std::move(Value));
                  });
    ASSERT_EQ(Io.run_one(), 1U);
    EXPECT_FALSE(Outcome.has_value());
    EXPECT_FALSE(Activity->IsRetired());
    Operation->Returned();
    Operation.reset();
    Io.run();
    EXPECT_EQ(Exception, nullptr);
    ASSERT_TRUE(Outcome.has_value());
    EXPECT_TRUE(*Outcome);
    EXPECT_TRUE(Activity->IsRetired());
}

/** @brief 原执行域停止时保留已完成操作的载体，重启后才可退休。 */
TEST(CarrierActivityReceipt, ReturnedOperationKeepsCarrierUntilStoppedExecutorRestarts)
{
    Net::io_context Io;
    Net::io_context Observer;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(
        Io.get_executor(), Prism::Transport::Detail::IoActivity::RetirementPolicy::OperationsDrained);
    auto Carrier = std::make_shared<int>(1);
    std::weak_ptr<int> WeakCarrier = Carrier;
    {
        auto Acquired = Activity->TryAcquire(Carrier);
        ASSERT_TRUE(Acquired);
        Carrier.reset();
        Io.stop();
        Acquired->Returned();
    }
    Activity->Seal();
    EXPECT_FALSE(WeakCarrier.expired());
    const auto Stopped = Drain(Observer, Activity);
    ASSERT_FALSE(Stopped);
    EXPECT_EQ(Stopped.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_FALSE(Activity->IsRetired());

    Io.restart();
    Io.run();
    EXPECT_TRUE(WeakCarrier.expired());
    Observer.restart();
    EXPECT_TRUE(Drain(Observer, Activity));
    EXPECT_TRUE(Activity->IsRetired());
}

/** @brief 数据预约未完成时执行域仍有工作，不能提前退出 run。 */
TEST(CarrierActivityReceipt, PendingOperationKeepsExecutorRunning)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(
        Io.get_executor(), Prism::Transport::Detail::IoActivity::RetirementPolicy::OperationsDrained);
    {
        auto Acquired = Activity->TryAcquire(std::make_shared<int>(1));
        ASSERT_TRUE(Acquired);
        Net::post(Io, [] {});
        ASSERT_EQ(Io.run_one(), 1U);
        const auto StoppedBeforeReturn = Io.stopped();
        if (StoppedBeforeReturn)
            Io.restart();
        Acquired->Returned();
        EXPECT_FALSE(StoppedBeforeReturn);
    }
    Io.run();
    Io.restart();
    Activity->Seal();
    EXPECT_TRUE(Drain(Io, Activity));
    EXPECT_TRUE(Activity->IsRetired());
}

/** @brief 数据槽全部使用后仍可关闭，真实退栈后可再次使用全部数据槽。 */
TEST(CarrierActivityReceipt, DataSlotsReuseAfterRetirementAndKeepControlCapacity)
{
    Net::io_context Io;
    using ActivityType = Prism::Transport::Detail::IoActivity;
    auto Activity =
        std::make_shared<ActivityType>(Io.get_executor(), ActivityType::RetirementPolicy::OperationsDrained);
    auto Carrier = std::make_shared<int>(1);
    for (int Round = 0; Round < 2; ++Round)
    {
        {
            std::vector<ActivityType::Operation> Operations;
            Operations.reserve(64);
            for (std::size_t Index = 0; Index < 64; ++Index)
            {
                auto Acquired = Activity->TryAcquire(Carrier);
                ASSERT_TRUE(Acquired);
                Operations.push_back(std::move(*Acquired));
            }
            const auto Full = Activity->TryAcquire(Carrier);
            ASSERT_FALSE(Full);
            EXPECT_EQ(Full.error().Code, Prism::Fault::Code::ResourceUnavailable);
            auto Control = Activity->TryAcquireControl(Carrier);
            ASSERT_TRUE(Control);
            Control->Returned();
            for (auto& Operation : Operations)
                Operation.Returned();
        }
        Io.run();
        Io.restart();
    }
    Activity->Seal();
    EXPECT_TRUE(Drain(Io, Activity));
    EXPECT_TRUE(Activity->IsRetired());
}

/** @brief 普通控制槽满载时最终关闭仍拥有独立预约，所有回执真实退栈后可以退休。 */
TEST(CarrierActivityReceipt, CloseReservationSurvivesFullControlCapacity)
{
    Net::io_context Io;
    using ActivityType = Prism::Transport::Detail::IoActivity;
    auto Activity =
        std::make_shared<ActivityType>(Io.get_executor(), ActivityType::RetirementPolicy::OperationsDrained);
    auto Carrier = std::make_shared<int>(1);
    {
        std::vector<ActivityType::Operation> Operations;
        Operations.reserve(65);
        for (std::size_t Index = 0; Index < 65; ++Index)
        {
            auto Acquired = Activity->TryAcquireControl(Carrier);
            ASSERT_TRUE(Acquired);
            Operations.push_back(std::move(*Acquired));
        }
        const auto Full = Activity->TryAcquireControl(Carrier);
        ASSERT_FALSE(Full);
        EXPECT_EQ(Full.error().Code, Prism::Fault::Code::ResourceUnavailable);
        auto Close = Activity->TryAcquireCloseControl(Carrier);
        ASSERT_TRUE(Close);
        Close->Returned();
        for (auto& Operation : Operations)
            Operation.Returned();
    }
    Io.run();
    Io.restart();
    Activity->Seal();
    EXPECT_TRUE(Drain(Io, Activity));
    EXPECT_TRUE(Activity->IsRetired());
}

/** @brief 转交关闭的 child 回执未到时，ForwardActivity 不得宣称整条链退休。 */
TEST(CarrierActivityReceipt, ForwardedChildWaitsForAcceptedCloseDelivery)
{
    Net::io_context Io;
    auto Parent = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Child = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    Parent->RecordCloseAccepted();
    Parent->Seal();
    Parent->RecordCloseDelivered();
    Child->RecordCloseAccepted();
    Child->Seal();
    Prism::Transport::ActOwner Forward(Parent, Child);
    Forward.RequireChildDrain();
    std::optional<Result> Outcome;
    std::exception_ptr Exception;
    Net::co_spawn(Io, Forward.Activity()->Drain(),
                  [&](std::exception_ptr Error, Result Value)
                  {
                      Exception = std::move(Error);
                      Outcome.emplace(std::move(Value));
                  });
    ASSERT_EQ(Io.run_one(), 1U);
    EXPECT_FALSE(Outcome.has_value());
    EXPECT_TRUE(Parent->IsRetired());
    EXPECT_FALSE(Child->IsRetired());
    Child->RecordCloseDelivered();
    Io.run();
    EXPECT_EQ(Exception, nullptr);
    ASSERT_TRUE(Outcome.has_value());
    EXPECT_TRUE(*Outcome);
    EXPECT_TRUE(Forward.Activity()->IsRetired());
}

TEST(CarrierActivityReceipt, ChildPinLivesUntilOperationRetires)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(
        Io.get_executor(), Prism::Transport::Detail::IoActivity::RetirementPolicy::OperationsDrained);
    auto Carrier = std::make_shared<int>(1);
    auto Child = std::make_shared<int>(2);
    std::weak_ptr<int> ChildObserver = Child;
    {
        auto Reservation = Activity->TryAcquire(Carrier);
        ASSERT_TRUE(Reservation);
        Reservation->AttachChildPin(std::move(Child));
        Reservation->Returned();
    }
    Activity->Seal();
    EXPECT_FALSE(ChildObserver.expired());
    Io.run();
    EXPECT_TRUE(ChildObserver.expired());
    EXPECT_TRUE(Activity->IsRetired());
}
