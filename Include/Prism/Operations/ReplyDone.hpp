/**
 * @file ReplyDone.hpp
 * @brief 管理请求响应写出的完成回执。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <memory>

namespace Prism::Operations
{

    namespace Net = boost::asio;

    /**
     * @brief 某个 HTTP 响应的单次本地写出回执。
     * @details 状态在内部 strand 上访问。
     * @note 等待超时不会取消 socket，也不改变业务结果。
     * @note 本地写出成功不表示对端应用已收到或处理响应。
     */
    class ReplyDone final
    {
        /** @brief 回执共享状态，完整定义位于实现文件。 */
        struct State;

    public:
        /** @brief 连接 owner 报告的本地写出结果或错误。 */
        using Outcome = std::expected<void, Prism::Fault::Failure>;
        /** @brief 回报受理状态或通知错误。 */
        using Completion = std::expected<bool, Prism::Fault::Failure>;
        /** @brief 使用稳态时钟的绝对截止时间。 */
        using Deadline = std::chrono::steady_clock::time_point;

        /**
         * @brief 在连接执行域创建尚未完成的响应回执。
         * @param Executor 内部 strand 使用的执行器；其上下文须在异步操作期间保持有效并被驱动。
         * @return 新回执；回执副本共享同一状态。
         */
        [[nodiscard]] static auto Create(Net::any_io_executor Executor)
            -> ReplyDone;

        /**
         * @brief 等待连接 owner 报告完整本地写出或失败。
         * @param Limit 稳态时钟绝对截止时间；以结果在 strand 上的记录时刻判断是否超时。
         * @return 等待结束后返回写入结果；超时、调度或通知失败返回错误，
         *         已开始过等待且仍无结果时返回 Blocked。
         * @note 计时器等待返回错误且尚无结果时，以 Blocked 附带原生错误结束。
         * @note 回执对象须存活至协程开始执行并复制内部状态。
         */
        [[nodiscard]] auto WaitAsync(const Deadline Limit) const
            -> Net::awaitable<Outcome>;

        /**
         * @brief 连接 owner 报告一次本地写出结果或此前发生的失败。
         * @param Result 完整写出时为成功；写出失败或未开始时可携带错误。
         * @return 等待结果处理及通知；新结果受理为 true，重复或等待结束后到达为 false，
         *         调度或通知失败返回错误。
         * @note 通知失败时结果可能已经记录；回执对象须存活至协程开始执行并复制内部状态。
         */
        [[nodiscard]] auto CompleteAsync(Outcome Result) const
            -> Net::awaitable<Completion>;

    private:
        /**
         * @brief 将异常转换为回执错误。
         * @param Exception 待转换的异常；空异常或未知异常映射为 Blocked。
         * @return 系统异常对应的原生错误，或 Blocked。
         */
        [[nodiscard]] static auto FailureFromException(const std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 在内部 strand 上等待回执状态或截止时间。
         * @param StateValue 借用的共享状态指针，须保持有效直至协程返回。
         * @param Limit 稳态时钟绝对截止时间。
         * @return 等待结束后交付写出结果、超时或通知错误。
         */
        [[nodiscard]] static auto WaitOnStrand(const std::shared_ptr<State>& StateValue, const Deadline Limit)
            -> Net::awaitable<Outcome>;

        /**
         * @brief 在内部 strand 上记录结果并尝试唤醒等待者。
         * @param StateValue 借用的共享状态指针，须保持有效直至协程返回。
         * @param Result 待记录的写出结果或错误。
         * @return 等待处理结束；受理为 true，重复或迟到为 false，通知失败返回错误。
         */
        [[nodiscard]] static auto CompleteOnStrand(const std::shared_ptr<State>& StateValue, Outcome Result)
            -> Net::awaitable<Completion>;

        /**
         * @brief 构造回执等待超时错误。
         * @return 带原生 timed_out 错误的 Timeout。
         */
        [[nodiscard]] static auto TimeoutFailure() noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 包装已创建的回执状态。
         * @param StateValue 交给回执持有的共享状态。
         */
        explicit ReplyDone(std::shared_ptr<State> StateValue);

        /** @brief 回执副本与进行中的操作共用的状态。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Operations
