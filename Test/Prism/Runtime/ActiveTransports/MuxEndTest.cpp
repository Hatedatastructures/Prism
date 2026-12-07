/** @file MuxEndTest.cpp @brief 验证 Mux 正常退休与拒绝取消的分流。 */
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 记录多路复用载体关闭测试中的调用和退休状态。 */
    struct MuxCloseState final
    {
        /** @brief 取消入口调用次数。 */
        std::atomic<std::size_t> CancelCalls{0U};
        /** @brief 关闭入口调用次数。 */
        std::atomic<std::size_t> CloseCalls{0U};
        /** @brief 活动是否已封止。 */
        std::atomic<bool> Sealed{false};
        /** @brief 测试活动是否已标记退休。 */
        std::atomic<bool> Retired{false};
    };

    /** @brief 为多路复用关闭测试提供可观察的载体活动状态。 */
    class MuxCloseActivity final : public Prism::Contract::TransportAction
    {
    public:
        /**
         * @brief 创建持有执行器和测试状态的活动。
         * @param Executor 按值接收的执行器。
         * @param State 按值持有的非空关闭测试状态。
         */
        MuxCloseActivity(Net::any_io_executor Executor, std::shared_ptr<MuxCloseState> State)
            : Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /** @brief 标记测试活动已封止。 */
        auto Seal() noexcept
            -> void override
        {
            State_->Sealed.store(true, std::memory_order_release);
        }

        /**
         * @brief 查询测试活动的退休标志。
         * @return 已标记退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return State_->Retired.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询测试活动使用的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 向活动执行器调度后检查封止并标记退休。
         * @return 未封止时返回 InvalidArgument；已封止时标记退休并返回成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            co_await Net::dispatch(Executor_, Net::use_awaitable);
            if (!State_->Sealed.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            State_->Retired.store(true, std::memory_order_release);
            co_return std::expected<void, Failure>{};
        }

    private:
        /** @brief 测试活动使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 活动共享的关闭测试状态。 */
        std::shared_ptr<MuxCloseState> State_;
    };

    /** @brief 模拟可观察取消和关闭的多路复用会话。 */
    class MuxCloseProbe final : public Prism::Contract::MuxSession
    {
    public:
        /**
         * @brief 创建可观察关闭状态的测试会话。
         * @param Executor 按值接收的活动执行器。
         * @param State 按值持有的非空关闭测试状态。
         */
        MuxCloseProbe(Net::any_io_executor Executor, std::shared_ptr<MuxCloseState> State)
            : State_(std::move(State)),
              Activity_(std::make_shared<MuxCloseActivity>(std::move(Executor), State_))
        {
        }

        /**
         * @brief 获取会话的测试活动。
         * @return 共享持有的活动对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 立即完成测试会话运行。
         * @param Request 按值接收但不使用的根会话请求。
         * @return 等待协程结束并返回成功。
         */
        [[nodiscard]] auto Run(Prism::Contract::MuxRootRequest Request)
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            (void)Request;
            co_return std::expected<void, Failure>{};
        }

        /**
         * @brief 查询测试活动的退休状态。
         * @return 返回活动记录的退休标志。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Activity_->IsRetired();
        }

        /** @brief 记录一次取消调用。 */
        auto Cancel() noexcept
            -> void override
        {
            State_->CancelCalls.fetch_add(1U, std::memory_order_relaxed);
        }

        /** @brief 记录一次关闭调用。 */
        auto Close() noexcept
            -> void override
        {
            State_->CloseCalls.fetch_add(1U, std::memory_order_relaxed);
        }

    private:
        /** @brief 会话共享的关闭测试状态。 */
        std::shared_ptr<MuxCloseState> State_;
        /** @brief 会话持有的测试活动。 */
        std::shared_ptr<MuxCloseActivity> Activity_;
    };

    TEST(ActiveTransportsMuxClose, FinalizeClosesWithoutRequestingCancellation)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto State = std::make_shared<MuxCloseState>();
        auto Mux = std::make_shared<MuxCloseProbe>(Context->Io.get_executor(), State);
        const auto Activity = Mux->Activity();
        const auto Domain = Prism::Runtime::TransportDomain::Create(Activity->Executor(), Activity);
        ASSERT_TRUE(Domain);

        Prism::Runtime::ActTrans Active;
        auto Stored = Active.StoreMux(Mux, *Domain);
        ASSERT_TRUE(Stored);
        Stored->reset();
        auto Outcome = std::expected<void, Failure>{std::unexpected(Failure{Prism::Fault::Code::Blocked})};
        std::exception_ptr Exception;
        Net::co_spawn(Context->Io, Active.Finalize(),
            [&Outcome, &Exception](std::exception_ptr Error, std::expected<void, Failure> Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Context->Io.run();

        EXPECT_FALSE(Exception);
        ASSERT_TRUE(Outcome);
        EXPECT_EQ(State->CancelCalls.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(State->CloseCalls.load(std::memory_order_acquire), 1U);
        EXPECT_TRUE(Mux->IsRetired());
    }

    TEST(ActiveTransportsMuxClose, RejectedMuxStillReceivesCancellation)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto RejectedState = std::make_shared<MuxCloseState>();
        auto DomainState = std::make_shared<MuxCloseState>();
        auto Rejected = std::make_shared<MuxCloseProbe>(Context->Io.get_executor(), RejectedState);
        auto DomainMux = std::make_shared<MuxCloseProbe>(Context->Io.get_executor(), DomainState);
        const auto DomainActivity = DomainMux->Activity();
        const auto Domain =
            Prism::Runtime::TransportDomain::Create(DomainActivity->Executor(), DomainActivity);
        ASSERT_TRUE(Domain);

        Prism::Runtime::ActTrans Active;
        const auto Stored = Active.StoreMux(Rejected, *Domain);
        ASSERT_FALSE(Stored);
        EXPECT_EQ(Stored.error().Code, Prism::Fault::Code::InvalidArgument);
        Context->Io.run();

        EXPECT_EQ(RejectedState->CancelCalls.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(RejectedState->CloseCalls.load(std::memory_order_acquire), 1U);
        EXPECT_TRUE(Rejected->IsRetired());
        EXPECT_EQ(DomainState->CancelCalls.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(DomainState->CloseCalls.load(std::memory_order_acquire), 0U);
    }
} // namespace
