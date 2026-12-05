/** @file Replay.cpp @brief Replay 接管关闭时传播底层失败并保持 drain 责任。 */
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/Activity/IoActivity.hpp>
#include <Prism/Transport/ReplayIo.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

#include <TestSupport/Fixtures/Transport.hpp>

namespace
{
    namespace Net = boost::asio;
    using Result = std::expected<void, Prism::Fault::Failure>;

    /** @brief 记录排空次数并始终返回 Blocked 的子活动探针。 */
    class ChildDrainProbe final : public Prism::Contract::CarrAct
    {
    public:
        /**
         * @brief 创建记录排空调用的子活动探针。
         * @param Executor 探针返回给调用方的执行器。
         */
        explicit ChildDrainProbe(Net::any_io_executor Executor) : Executor_(std::move(Executor))
        {
        }

        /** @brief 忽略封止请求，保持探针未退休。 */
        auto Seal() noexcept
            -> void override
        {
        }

        /**
         * @brief 获取探针的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 查询探针是否退休。
         * @return 此探针始终返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 记录一次排空尝试。
         * @return 等待结束后始终返回 Blocked。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<Result> override
        {
            ++DrainCalls_;
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        /**
         * @brief 查询排空尝试次数。
         * @return Drain 开始执行的次数。
         */
        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

    private:
        /** @brief 探针对外提供的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 已执行的排空尝试次数。 */
        std::size_t DrainCalls_{0};
    };

    /** @brief 保存下层测试载体的关闭错误、次数和打开状态。 */
    struct InnerCloseState final
    {
        /** @brief 首次关闭返回的领域及原生错误。 */
        Prism::Fault::Failure Failure{
            Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset))};
        /** @brief 下层载体收到的关闭次数。 */
        std::atomic<std::size_t> CloseCalls{0};
        /** @brief 下层载体是否仍处于打开状态。 */
        std::atomic<bool> Open{true};
    };

    /** @brief 首次关闭返回指定错误，之后的关闭标记端点关闭。 */
    class FailingInnerTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建可记录关闭失败的下层测试载体。
         * @param Executor 载体和完成回调使用的执行器。
         * @param State 共享的关闭结果和状态。
         * @param Activity 共享的子活动探针。
         */
        FailingInnerTransmission(Net::any_io_executor Executor, std::shared_ptr<InnerCloseState> State,
                                 std::shared_ptr<ChildDrainProbe> Activity)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), State_(std::move(State)),
              Activity_(std::move(Activity))
        {
        }

        /**
         * @brief 获取测试载体的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 获取下层活动探针。
         * @return 共享持有的子活动状态。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 查询下层关闭尝试次数。
         * @return 已执行的 OnClose 次数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return State_->CloseCalls.load(std::memory_order_acquire);
        }

        /**
         * @brief 异步报告读取已到末尾。
         * @param 1 未使用的接收缓冲。
         * @param Handler 接收零字节和 Eof 的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        /**
         * @brief 异步报告整个输入缓冲写入成功。
         * @param Buffer 测试仅使用其字节数的输入缓冲。
         * @param Handler 接收字节数和成功结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 异步报告写半关闭成功。
         * @param Handler 接收成功结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 查询测试载体的打开状态。
         * @return 尚未成功关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 首次返回预设错误，后续调用关闭测试载体。
         * @return 首次返回预设失败；后续返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Call = State_->CloseCalls.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (Call == 1)
                return std::unexpected(State_->Failure);
            State_->Open.store(false, std::memory_order_release);
            return {};
        }

        /**
         * @brief 接收取消请求且不改变测试状态。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 载体和完成回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享的关闭错误、次数和打开状态。 */
        std::shared_ptr<InnerCloseState> State_;
        /** @brief 供测试观察排空尝试的子活动。 */
        std::shared_ptr<ChildDrainProbe> Activity_;
    };

    /** @brief 保存 Replay 关闭失败场景的资源与观察结果。 */
    struct ReplayCloseScenario final
    {
        /** @brief 被测的 Replay 载体。 */
        std::shared_ptr<Prism::Transport::ReplayIo> Replay;
        /** @brief 可观察关闭调用的下层载体。 */
        std::shared_ptr<FailingInnerTransmission> Inner;
        /** @brief 可观察排空调用的子活动。 */
        std::shared_ptr<ChildDrainProbe> ChildActivity;
        /** @brief 预期从下层传播的关闭错误。 */
        Prism::Fault::Failure Expected;
        /** @brief 已完成关闭尝试的结果；尚未完成时为空。 */
        std::optional<Prism::IoCarrier::ControlResult> CloseResult;
        /** @brief 父活动排空结果；尚未等待时为空。 */
        std::optional<Result> ParentDrain;
    };

    /**
     * @brief 检查下层关闭失败及 wrapper 活动排空结果。
     * @param Scenario 共享持有的测试场景。
     * @return 等待关闭尝试与父活动排空；前置条件失败时提前结束。
     */
    auto RunAcceptedInnerCloseFailure(std::shared_ptr<ReplayCloseScenario> Scenario)
        -> Net::awaitable<void>
    {
        Scenario->CloseResult.emplace(co_await Scenario->Replay->CloseUnderlying());
        EXPECT_FALSE(*Scenario->CloseResult);
        if (*Scenario->CloseResult)
        {
            ADD_FAILURE() << "CloseUnderlying reported success after the accepted inner close failed";
            co_return;
        }
        EXPECT_EQ(Scenario->CloseResult->error().Code, Scenario->Expected.Code);
        EXPECT_EQ(Scenario->CloseResult->error().Native, Scenario->Expected.Native);
        EXPECT_EQ(Scenario->Inner->CloseCalls(), 1U);

        // 只退休 wrapper parent，检查失败 child 是否被错误登记为 Replay 的关闭责任。
        auto Parent = std::dynamic_pointer_cast<Prism::Transport::Detail::IoActivity>(
            Scenario->Replay->Prism::IoCarrier::Activity());
        if (!Parent)
        {
            ADD_FAILURE() << "Replay parent activity was unavailable";
            co_return;
        }
        Parent->RecordCloseAccepted();
        Parent->Seal();
        Parent->RecordCloseDelivered();
        Scenario->ParentDrain.emplace(co_await Scenario->Replay->Activity()->Drain());
    }
}

TEST(Snapshot, AcceptedInnerCloseFailurePreservesNativeCauseWithoutChildDrain)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
    auto State = std::make_shared<InnerCloseState>();
    auto ChildActivity = std::make_shared<ChildDrainProbe>(Context->Io.get_executor());
    auto Inner = std::make_shared<FailingInnerTransmission>(Context->Io.get_executor(), State, ChildActivity);
    const auto Expected = State->Failure;
    auto Replay = Prism::Transport::ReplayIo::Create(Inner,
                                                     {64U * 1024U, Prism::Transport::ReplayMode::Candidate,
                                                      Prism::Testing::MakeTransportBytes()})
                      .value();
    auto Scenario = std::make_shared<ReplayCloseScenario>(
        ReplayCloseScenario{Replay, Inner, ChildActivity, Expected, {}, {}});

    std::exception_ptr Exception;
    Net::co_spawn(Context->Io, RunAcceptedInnerCloseFailure(Scenario),
                  [&Exception, Context](std::exception_ptr Error)
                  {
                      Exception = std::move(Error);
                      Context->Io.stop();
                  });
    // 子载体关闭失败后会保留到显式重试，完成回调处停止本轮调度。
    Context->Io.run();

    ASSERT_EQ(Exception, nullptr);
    ASSERT_TRUE(Scenario->CloseResult.has_value());
    ASSERT_FALSE(*Scenario->CloseResult);
    EXPECT_EQ(Scenario->CloseResult->error().Native, Expected.Native);
    ASSERT_TRUE(Scenario->ParentDrain.has_value());
    EXPECT_TRUE(*Scenario->ParentDrain);
    EXPECT_EQ(ChildActivity->DrainCalls(), 0U);
    EXPECT_TRUE(Replay->Activity()->IsRetired());
    EXPECT_EQ(Inner->CloseCalls(), 1U);

    Context->Io.restart();
    Storage->Retry();
    Context->Io.run();
    EXPECT_EQ(Inner->CloseCalls(), 2U);
    EXPECT_FALSE(Inner->IsOpen());
    EXPECT_EQ(Storage->Pending(), 0U);
}
