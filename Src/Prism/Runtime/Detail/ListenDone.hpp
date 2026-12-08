/**
 * @file ListenDone.hpp
 * @brief detached listener 协程的 completion signal owner。
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <memory>
#include <utility>

namespace Prism::Runtime::Detail
{

    namespace Net = boost::asio;

    /** @brief 记录监听器操作的完成状态并通知等待者。 */
    class ListenDone final
    {
    public:
        /**
         * @brief 创建容量为一的完成通知通道。
         * @param ExecutorValue 按值接收的通道执行器。
         */
        explicit ListenDone(Net::any_io_executor ExecutorValue) : Signal(std::move(ExecutorValue), 1)
        {
        }

        /**
         * @brief 设置待完成的并发接收循环计数；不清空已排队的通知。
         * @param Count 需要等待完成的循环数量，默认 1。
         */
        auto Reset(std::size_t Count = 1U) noexcept
            -> void;

        /** @brief 递减剩余计数并在最后一个循环结束时投递通知；归零后重复调用无效。 */
        auto Complete() noexcept
            -> void;

        /**
         * @brief 查询完成标志。
         * @return 标志已置位时为 true，否则为 false。
         */
        [[nodiscard]] auto IsComplete() const noexcept
            -> bool;

        /**
         * @brief 等待一次完成通知的接收。
         * @return 标志已置位时立即结束，否则等待一次通道接收结束。
         * @note 接收错误被忽略；返回后须查询完成标志判断是否完成。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<void>;

    private:
        /** @brief 接收完成通知的通道类型。 */
        using Channel = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 保存至多一条完成通知。 */
        Channel Signal;
        /** @brief 尚未完成的并发接收循环数量；初始为 0（已完成）。 */
        std::atomic<std::size_t> ActiveCount{0U};
    };

    /** @brief 在作用域退出时标记监听器操作完成。 */
    class ListenerCompletionGuard final
    {
    public:
        /**
         * @brief 按值保留要在作用域退出时通知的完成状态。
         * @param CompletionValue 完成状态，可为空。
         */
        explicit ListenerCompletionGuard(std::shared_ptr<ListenDone> CompletionValue)
            : Value(std::move(CompletionValue))
        {
        }

        /** @brief 完成状态非空时标记完成。 */
        ~ListenerCompletionGuard() noexcept
        {
            if (Value)
            {
                Value->Complete();
            }
        }

        /**
         * @brief 禁止复制完成守卫。
         * @param 1 被禁止复制的守卫。
         */
        ListenerCompletionGuard(const ListenerCompletionGuard&) = delete;

        /**
         * @brief 禁止复制赋值完成守卫。
         * @param 1 被禁止复制的守卫。
         * @return 此操作已禁用。
         */
        auto operator=(const ListenerCompletionGuard&) -> ListenerCompletionGuard& = delete;

    private:
        /** @brief 作用域退出时通知的完成状态。 */
        std::shared_ptr<ListenDone> Value;
    };

} // namespace Prism::Runtime::Detail
