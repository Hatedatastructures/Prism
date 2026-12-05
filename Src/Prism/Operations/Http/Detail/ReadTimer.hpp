/**
 * @file ReadTimer.hpp
 * @brief Operations HTTP 请求读取期限任务。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <functional>
#include <memory>
#include <optional>

namespace Prism::Operations::HttpConnection::Detail
{

    namespace Net = boost::asio;

    /** @brief 读取期限任务中原生错误的发生位置。 */
    enum class ReadDeadlineErrorSource
    {
        /** @brief 等待计时器的结果。 */
        TimerWait,
        /** @brief 取消计时器的结果。 */
        TimerCancel,
        /** @brief 到期后取消 socket 操作的结果。 */
        SocketCancel,
    };

    /** @brief 读取期限任务状态，定义见下方。 */
    struct ReadTimer;

    /** @brief 保存读取期限触发时的取消和失败通知操作。 */
    struct ReadDeadlineActions final
    {
        /** @brief 期限到达后请求取消 socket 操作并返回原生结果。 */
        std::function<boost::system::error_code()> CancelSocket;
        /** @brief 将期限任务及其首次失败通知服务 owner。 */
        std::function<void(const std::shared_ptr<ReadTimer>&, const boost::system::error_code&)>
            ReportFailure;
    };

    /** @brief 保存读取期限计时器、完成通知和失败发布状态。 */
    struct ReadTimer final
    {
        /**
         * @brief 创建使用同一执行器的计时器及通知通道。
         * @param Executor 期限任务使用的执行器；调用方须保持其上下文存活。
         * @param Deadline 从构造时开始计算的相对期限。
         * @param ActionsValue 按值接收的 socket 取消与失败通知操作。
         */
        ReadTimer(Net::any_io_executor Executor, std::chrono::milliseconds Deadline,
                         ReadDeadlineActions ActionsValue);

        /** @brief 本任务使用的共享期限计时器。 */
        std::shared_ptr<Net::steady_timer> Timer;
        /** @brief 通知等待方期限任务完成回调已设置完成状态。 */
        Net::experimental::channel<void(boost::system::error_code)> Completion;
        /** @brief 通知等待方服务 owner 已处理期限失败的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> FailureOwnerPublication;
        /** @brief 到期取消及失败通知操作。 */
        ReadDeadlineActions Actions;
        /** @brief 首次记录的期限任务失败。 */
        std::optional<boost::system::error_code> Failure;
        /** @brief 服务 owner 是否已记录并处理期限失败。 */
        std::atomic<bool> FailureOwnerPublished{false};
        /** @brief 向服务 owner 通知或发布回执是否失败。 */
        std::atomic<bool> FailureOwnerNotificationFailed{false};
        /** @brief 期限任务完成回调是否已设置完成状态。 */
        bool Finished{false};
        /** @brief 期限任务是否已记录失败。 */
        bool Failed{false};
    };

    /**
     * @brief 在 socket 执行器上发起读取期限任务。
     * @param Socket 调用期间借用的非空 socket；关联执行域须覆盖任务。
     * @param Deadline 从任务构造开始计算的相对期限。
     * @param Actions 按值接收的 socket 取消与失败通知操作。
     * @return 共享的期限任务；协程和完成回调也持有该任务。
     * @note 构造或发起失败可沿调用路径抛出异常。
     */
    [[nodiscard]] auto StartReadDeadline(const std::shared_ptr<Net::ip::tcp::socket>& Socket,
                                         std::chrono::milliseconds Deadline, ReadDeadlineActions Actions)
        -> std::shared_ptr<ReadTimer>;

    /**
     * @brief 处理计时器等待结果；正常到期时请求取消 socket 操作。
     * @param Task 调用期间借用的非空期限任务。
     * @param WaitError 计时器等待的原生结果；operation_aborted 表示取消等待。
     * @note 非预期等待或 socket 取消失败会通知失败 owner。
     */
    auto CompleteReadDeadlineWait(const std::shared_ptr<ReadTimer>& Task,
                                  const boost::system::error_code& WaitError) noexcept
        -> void;

    /**
     * @brief 处理期限协程完成并通知任务等待方。
     * @param Task 调用期间借用的非空期限任务。
     * @param Failure 协程异常指针，可为空。
     * @note 异常或完成通知失败会记录期限任务失败。
     */
    auto CompleteReadDeadlineTask(const std::shared_ptr<ReadTimer>& Task,
                                  const std::exception_ptr& Failure) noexcept
        -> void;

    /**
     * @brief 取消期限计时器并等待任务及必要的失败发布通知。
     * @param Task 借用的任务共享指针，须保持至等待结束；为空时立即成功。
     * @return 等待后任务无失败或任务为空时为 true；任务或通知失败时为 false。
     * @note 等待任务完成时禁用该协程的取消，失败仍须由服务 owner 处理。
     */
    [[nodiscard]] auto CancelReadDeadline(const std::shared_ptr<ReadTimer>& Task)
        -> Net::awaitable<bool>;

    /**
     * @brief 判断期限任务的原生结果是否属于非预期错误。
     * @param Source 产生错误的操作。
     * @param Error 待检查的原生错误。
     * @return 非零错误返回 true；计时器等待的 operation_aborted 和无错误返回 false。
     */
    [[nodiscard]] auto HasUnexpectedReadDeadlineError(ReadDeadlineErrorSource Source,
                                                      const boost::system::error_code& Error) noexcept
        -> bool;

} // namespace Prism::Operations::HttpConnection::Detail
