/**
 * @file Reaper.hpp
 * @brief 将拥有型动作交付到唯一原 executor。
 */
#pragma once
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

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
    /**
     * @brief 将拥有型动作交付给资源的原执行器。
     * @details 投递受理不表示 I/O 已退栈。
     */
    class ExecutorReaper final : public std::enable_shared_from_this<ExecutorReaper>
    {
        /** @brief 限制交付 owner 只能通过其工厂创建的构造令牌。 */
        struct Construction final
        {
        private:
            friend class ExecutorReaper;
            /** @brief 仅允许工厂创建构造令牌。 */
            Construction() = default;
        };

        /**
         * @brief 识别执行器或 strand 包装中的外部 io_context，不创建 owner。
         * @param Executor 待检查的执行器。
         * @return 借用的上下文指针；无法识别时为空。调用方须保活外部上下文至 Drain。
         */
        [[nodiscard]] static auto FindIo(const boost::asio::any_io_executor& Executor) noexcept
            -> boost::asio::io_context*;

        /** @brief 保存目标执行器、上下文引用和交付计数状态。 */
        struct State final
        {
            /**
             * @brief 记录执行器及可识别的上下文。
             * @param Value 按值接收的目标执行器。
             */
            explicit State(boost::asio::any_io_executor Value);
            /** @brief 正式上下文所有者的弱引用。 */
            std::weak_ptr<IoContextOwner> Context;
            /** @brief 接收交付动作的目标执行器。 */
            boost::asio::any_io_executor Executor;
            /** @brief 创建状态时是否识别到正式上下文所有者。 */
            bool RegisteredContext;
            /** @brief 可识别时借用的 io_context；无法识别时为空。 */
            boost::asio::io_context* ExternalIo;
            /** @brief 尚未释放的交付预约数。 */
            std::atomic<std::size_t> Pending{0};
            /** @brief 已记录的隔离动作数。 */
            std::atomic<std::size_t> QuarantinedCount{0};
            /** @brief 交付动作抛出异常的累计次数。 */
            std::atomic<std::size_t> ActionFailures{0};
            /** @brief 是否已封止后续动作执行。 */
            std::atomic<bool> Quarantined{false};
        };

        /** @brief 投递/handler 析构均精确释放一次 pending，不将失败伪装成功。 */
        struct PendingReservation final
        {
            /**
             * @brief 保活交付 owner 并增加预约计数。
             * @param Value 非空交付 owner。
             */
            explicit PendingReservation(std::shared_ptr<ExecutorReaper> Value);

            /**
             * @brief 移交已有预约。
             * @param Other 被移交的预约。
             */
            PendingReservation(PendingReservation&& Other) noexcept;

            /**
             * @brief 禁止复制交付预约。
             * @param 1 被禁止复制的预约。
             */
            PendingReservation(const PendingReservation&) = delete;

            /** @brief 持有预约时递减 pending 计数。 */
            ~PendingReservation();
            /** @brief 保活的交付 owner；移交后为空。 */
            std::shared_ptr<ExecutorReaper> Owner;
        };

        /**
         * @brief 持有已投递的动作及其待完成预约。
         * @tparam Action 待交付的动作类型。
         */
        template <class Action>
        struct PostedAction final
        {
            /** @brief 随处理器销毁而归还的交付预约。 */
            PendingReservation Reservation;
            /** @brief 按值持有的待交付动作。 */
            Action Work;

            /** @brief 执行动作或处理隔离；动作异常不穿透处理器。 */
            auto operator()() noexcept
                -> void
            {
                RunPostedAction(Reservation.Owner->State_, Work);
            }
        };

    public:
        /**
         * @brief 创建共享的交付 owner。
         * @param Value 目标执行器；外部上下文须由调用者保活至 Drain。
         * @return 共享 owner；排队预约保活它直到 handler 销毁。
         */
        [[nodiscard]] static auto Create(boost::asio::any_io_executor Value)
            -> std::shared_ptr<ExecutorReaper>;

        /**
         * @brief 观察执行器对应的上下文是否可用。
         * @param Executor 待查询的执行器。
         * @return 空执行器或已识别且停止的上下文返回 false；无法识别的非空执行器返回 true。
         * @note true 不保证有线程驱动或后续交付成功。
         */
        [[nodiscard]] static auto CanDispatch(const boost::asio::any_io_executor& Executor) noexcept
            -> bool;

        /**
         * @brief 使用工厂令牌创建交付 owner。
         * @param 1 工厂持有的构造令牌。
         * @param Value 按值接收的目标执行器。
         */
        ExecutorReaper(Construction, boost::asio::any_io_executor Value);

        /**
         * @brief 禁止复制交付 owner。
         * @param 1 被禁止复制的 owner。
         */
        ExecutorReaper(const ExecutorReaper&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的 owner。
         * @return 此操作已禁用。
         */
        auto operator=(const ExecutorReaper&) -> ExecutorReaper& = delete;

        /**
         * @brief 按值提交动作到原执行器。
         * @tparam Action 动作类型。
         * @param Work 转移给执行器的动作；调用方须预先保留关闭资源。
         * @return 成功表示已投递，仍可能因隔离而不执行；未能投递时返回 Blocked。
         * @details 资源自身负责取消、半关闭和最终关闭。
         */
        template <class Action>
        [[nodiscard]] auto Post(Action Work)
            -> std::expected<void, Prism::Fault::Failure>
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

        /**
         * @brief 从任意线程标记交付为封止。
         * @note 不等待在途 handler，不关闭资源，也不表示排空。
         */
        auto Quarantine() noexcept
            -> void;

        /**
         * @brief 读取交付封止状态。
         * @return 已封止时返回 true，否则返回 false；不表示实际资源已经退休。
         */
        [[nodiscard]] auto IsQuarantined() const noexcept
            -> bool
        {
            return State_.Quarantined.load();
        }

        /**
         * @brief 观察当前交付状态。
         * @return 已封止、关联上下文失效或已识别的上下文停止时返回 false，否则返回 true。
         * @note 无法识别的执行器返回 true，不保证有线程驱动或后续交付成功。
         */
        [[nodiscard]] auto CanDispatch() const noexcept
            -> bool;

        /**
         * @brief 读取尚未释放的交付预约数。
         * @return 预约数；零计数不表示资源 I/O 已排空。
         */
        [[nodiscard]] auto Pending() const noexcept
            -> std::size_t
        {
            return State_.Pending.load();
        }

        /**
         * @brief 读取被隔离的动作数。
         * @return 已记录的动作数；对应资源仍归各自关闭 owner。
         */
        [[nodiscard]] auto QuarantinedCount() const noexcept
            -> std::size_t
        {
            return State_.QuarantinedCount.load();
        }

        /**
         * @brief 读取动作异常数。
         * @return 已记录的异常数；异常不穿透交付边界。
         */
        [[nodiscard]] auto ActionFailures() const noexcept
            -> std::size_t
        {
            return State_.ActionFailures.load();
        }

        /**
         * @brief 获取绑定的执行器。
         * @return 执行器副本；调用方须保活其上下文至全部 I/O 退栈。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor
        {
            return State_.Executor;
        }

    private:
        /**
         * @brief 根据隔离状态执行动作，捕获异常并向可用上下文发布。
         * @tparam Action 待执行的动作类型。
         * @param StateValue 借用的交付状态。
         * @param Work 借用的待执行动作。
         */
        template <class Action>
        static auto RunPostedAction(State& StateValue, Action& Work) noexcept
            -> void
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

        /**
         * @brief 对支持隔离回调的动作尝试通知隔离，忽略回调异常。
         * @tparam Action 动作类型。
         * @param Work 借用的已隔离动作。
         */
        template <class Action>
        static auto QuarantineAction(Action& Work) noexcept
            -> void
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

        /** @brief 交付 owner 的执行器和计数状态。 */
        State State_;
    };
} // namespace Prism::Executor
