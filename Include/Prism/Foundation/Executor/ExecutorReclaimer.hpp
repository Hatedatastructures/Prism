/** @file ExecutorReclaimer.hpp @brief 将拥有型动作交付到唯一原 executor。 */
#pragma once
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <utility>
namespace Prism::Executor
{
    /** @brief 共享拥有的交付 owner；普通拒绝返回 Failure，第三方致命异常交线程入口。
     * @details 本对象必须由 shared_ptr 持有；动作按值转移至 Asio，无临时 std::function，
     * 排队预约保活本对象直至 handler 真正销毁。调用方预先保留关闭实物；交付不代表 I/O 已退栈。
     * 隔离不调用动作，最终关闭仍属于实物原 executor；取消和半关闭由实际资源负责。
     */
    class ExecutorReclaimer final : public std::enable_shared_from_this<ExecutorReclaimer>
    {
        struct Construction final
        {
        private:
            friend class ExecutorReclaimer;
            Construction() = default;
        };
        /** @brief 外部 io_context 只借用至调用方 Drain；识别正式 strand 包装，不创建 owner。 */
        [[nodiscard]] static auto FindIo(const boost::asio::any_io_executor& Executor) noexcept
            -> boost::asio::io_context*;
        struct State final
        {
            explicit State(boost::asio::any_io_executor Value);
            std::weak_ptr<ContextOwner> Context;
            boost::asio::any_io_executor Executor;
            bool RegisteredContext;
            boost::asio::io_context* ExternalIo;
            std::atomic<std::size_t> Pending{0};
            std::atomic<std::size_t> QuarantinedCount{0};
            std::atomic<std::size_t> ActionFailures{0};
            std::atomic<bool> Quarantined{false};
        };
        /** @brief 投递/handler 析构均精确释放一次 pending，不将失败伪装成功。 */
        struct PendingReservation final
        {
            explicit PendingReservation(std::shared_ptr<ExecutorReclaimer> Value);
            PendingReservation(PendingReservation&& Other) noexcept;
            PendingReservation(const PendingReservation&) = delete;
            ~PendingReservation();
            std::shared_ptr<ExecutorReclaimer> Owner;
        };
        template <class Action>
        struct PostedAction final
        {
            PendingReservation Reservation;
            Action Work;

            auto operator()() noexcept -> void
            {
                RunPostedAction(Reservation.Owner->State_, Work);
            }
        };

    public:
        /** @brief 一次分配创建共享 owner；异步预约保活同一个对象。 */
        [[nodiscard]] static auto Create(boost::asio::any_io_executor Value)
            -> std::shared_ptr<ExecutorReclaimer>;
        /** @brief 无分配读取 executor 当前是否可交付；识别裸 io_context 及其 strand 包装。 */
        [[nodiscard]] static auto CanDispatch(const boost::asio::any_io_executor& Executor) noexcept -> bool;
        ExecutorReclaimer(Construction, boost::asio::any_io_executor Value);
        ExecutorReclaimer(const ExecutorReclaimer&) = delete;
        auto operator=(const ExecutorReclaimer&) -> ExecutorReclaimer& = delete;
        /** @brief 按值接管动作至原 executor；拒绝不执行并返回 Blocked；资源由预建关闭 owner 保活。 */
        template <class Action>
        [[nodiscard]] auto Post(Action Work) -> std::expected<void, Prism::Fault::Failure>
        {
            auto Owner = weak_from_this().lock();
            if (!Owner)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            PendingReservation Reservation(Owner);
            try
            {
                PostedAction<Action> Handler{std::move(Reservation), std::move(Work)};
                if (!CanDispatch())
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                if (State_.Quarantined.load(std::memory_order_seq_cst))
                {
                    State_.QuarantinedCount.fetch_add(1, std::memory_order_relaxed);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                boost::asio::post(State_.Executor, std::move(Handler));
            }
            catch (...)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            return {};
        }
        /** @brief 任意线程只封止动作；不关闭实物、不宣称排空。 */
        auto Quarantine() noexcept -> void;
        /** @brief 读取交付封止状态，不表示实际资源已经退休。 */
        [[nodiscard]] auto IsQuarantined() const noexcept -> bool
        {
            return State_.Quarantined.load();
        }
        /** @brief 读取绑定 context 当前是否可运行；调用方仍须处理提交竞态与最终交付。 */
        [[nodiscard]] auto CanDispatch() const noexcept -> bool;
        /** @brief 读取尚未释放的预约数；零计数不替代资源 owner 的实际 I/O 排空。 */
        [[nodiscard]] auto Pending() const noexcept -> std::size_t
        {
            return State_.Pending.load();
        }
        /** @brief 读取被隔离的动作数；对应资源仍归各自关闭 owner。 */
        [[nodiscard]] auto QuarantinedCount() const noexcept -> std::size_t
        {
            return State_.QuarantinedCount.load();
        }
        /** @brief 读取动作异常数；异常被限制在交付边界，不穿透 executor。 */
        [[nodiscard]] auto ActionFailures() const noexcept -> std::size_t
        {
            return State_.ActionFailures.load();
        }
        /** @brief 按值返回绑定 executor，调用方保持其 context 至全部 I/O 退栈。 */
        [[nodiscard]] auto Executor() const -> boost::asio::any_io_executor
        {
            return State_.Executor;
        }

    private:
        template <class Action>
        static auto RunPostedAction(State& StateValue, Action& Work) noexcept -> void
        {
            if (StateValue.Quarantined.load(std::memory_order_acquire))
            {
                StateValue.QuarantinedCount.fetch_add(1, std::memory_order_relaxed);
                QuarantineAction(Work);
                return;
            }
            try
            {
                Work();
            }
            catch (...)
            {
                StateValue.ActionFailures.fetch_add(1, std::memory_order_relaxed);
                if (const auto Context = StateValue.Context.lock(); Context && Context->Fatal)
                    Context->Fatal->Publish(std::current_exception());
            }
        }

        template <class Action>
        static auto QuarantineAction(Action& Work) noexcept -> void
        {
            if constexpr (requires(Action& Value) { Value.OnQuarantine(); })
            {
                try
                {
                    Work.OnQuarantine();
                }
                catch (...)
                {
                }
            }
        }
        State State_;
    };
} // namespace Prism::Executor
