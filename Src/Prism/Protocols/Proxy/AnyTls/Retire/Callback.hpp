/**
 * @file Callback.hpp
 * @brief AnyTLS 退休重试的投递、完成与保活回执。
 */
#pragma once

#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Anytls::Detail
{
    /** @brief 跟踪传输退休操作的启动和完成状态。 */
    struct TransferRetire::OperationTicket final
    {
        /**
         * @brief 创建并持有退休 owner。
         * @param Value 保活到操作退出的 owner。
         */
        explicit OperationTicket(std::shared_ptr<TransferRetire> Value) : Owner(std::move(Value))
        {
        }

        /** @brief 未完成时撤销调度或记录阻塞。 */
        ~OperationTicket()
        {
            if (!Owner || Completed.load(std::memory_order_acquire))
                return;
            if (!Started.load(std::memory_order_acquire))
                Owner->Scheduled_.store(false, std::memory_order_release);
            else
                Owner->Record({Prism::Fault::Code::Blocked});
        }

        /** @brief 标记本次关闭尝试已经开始。 */
        auto MarkStarted() noexcept
            -> void
        {
            Started.store(true, std::memory_order_release);
        }

        /** @brief 标记本次尝试结束并清除调度状态。 */
        auto MarkCompleted() noexcept
            -> void
        {
            Completed.store(true, std::memory_order_release);
            Owner->Scheduled_.store(false, std::memory_order_release);
        }

        /** @brief 保活退休 owner。 */
        std::shared_ptr<TransferRetire> Owner;
        /** @brief 关闭协程是否已开始。 */
        std::atomic<bool> Started{false};
        /** @brief 关闭协程是否已交付回执。 */
        std::atomic<bool> Completed{false};
    };

    /** @brief 投递退休重试并记录未调用的情况。 */
    struct TransferRetire::Delivery final
    {
        /** @brief 本次投递保留的操作回执。 */
        std::shared_ptr<OperationTicket> Ticket;
        /** @brief 回收器是否已调用本回调。 */
        bool Invoked{false};

        /**
         * @brief 接收本次投递的操作回执。
         * @param Value 操作回执。
         */
        explicit Delivery(std::shared_ptr<OperationTicket> Value) : Ticket(std::move(Value))
        {
        }

        /**
         * @brief 移动投递回调。
         * @param Other 被移动的回调。
         */
        Delivery(Delivery&& Other) noexcept : Ticket(std::move(Other.Ticket)), Invoked(Other.Invoked)
        {
        }

        /** @brief 未被调用时记录 Blocked。 */
        ~Delivery()
        {
            if (Ticket && !Invoked)
                Ticket->Owner->Record({Prism::Fault::Code::Blocked});
        }

        /** @brief 在回收执行器启动本次退休尝试。 */
        auto operator()()
            -> void
        {
            Invoked = true;
            Ticket->Owner->StartRetry(Ticket);
        }
    };

    /** @brief 交付退休重试结果并记录未调用的情况。 */
    struct TransferRetire::Completion final
    {
        /** @brief 本次完成回调保留的操作回执。 */
        std::shared_ptr<OperationTicket> Ticket;
        /** @brief 完成回调是否已被调用。 */
        bool Invoked{false};

        /**
         * @brief 接收本次完成回调的操作回执。
         * @param Value 操作回执。
         */
        explicit Completion(std::shared_ptr<OperationTicket> Value) : Ticket(std::move(Value))
        {
        }

        /**
         * @brief 移动完成回调。
         * @param Other 被移动的回调。
         */
        Completion(Completion&& Other) noexcept : Ticket(std::move(Other.Ticket)), Invoked(Other.Invoked)
        {
        }

        /** @brief 未被调用时记录 Blocked。 */
        ~Completion()
        {
            if (Ticket && !Invoked)
                Ticket->Owner->Record({Prism::Fault::Code::Blocked});
        }

        /**
         * @brief 交付协程异常或退休结果。
         * @param Exception 协程未捕获异常。
         * @param Result 退休协程结果。
         */
        auto operator()(std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Result)
            -> void
        {
            Invoked = true;
            const auto Owner = Ticket->Owner;
            if (Exception)
                Result =
                    std::unexpected(FailureFromExecutorException(Owner->Reclaimer_->Executor(), Exception));
            Owner->FinishAttempt(Ticket, Result);
        }
    };
} // namespace Prism::Anytls::Detail
