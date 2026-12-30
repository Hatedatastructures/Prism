/**
 * @file TrackedIo.hpp
 * @brief 实际完成持有槽，最后回调退出后才允许原域退休。
 */
#pragma once
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>

#include <atomic>

namespace Prism::Transport::Detail
{
    /**
     * @brief 将活动槽预约与用户完成处理器绑定。
     * @details 重复调用只交付第一次结果。
     * @note 未调用即析构时将处理器留在活动槽，以保留其持有的资源。
     *       此包装不关闭载体；最终退休仍由活动的排空回执确认。
     */
    class TrackedIo final
    {
    public:
        /** @brief 处理器关联的执行器类型。 */
        using executor_type = boost::asio::associated_executor_t<IoCallback>;
        /** @brief 处理器关联的分配器类型。 */
        using allocator_type = boost::asio::associated_allocator_t<IoCallback>;
        /** @brief 处理器关联的取消槽类型。 */
        using cancellation_slot_type = boost::asio::associated_cancellation_slot_t<IoCallback>;

        /**
         * @brief 接管活动预约和用户处理器。
         * @param Operation 按值移交的活动槽预约。
         * @param Handler 按值移交的用户完成处理器。
         */
        TrackedIo(IoActivity::Operation Operation, IoCallback Handler);

        /**
         * @brief 移交预约、处理器和完成状态。
         * @param Other 移出状态的包装对象。
         */
        TrackedIo(TrackedIo&& Other) noexcept;

        /** @brief 未交付时保留处理器并阻断活动退休。 */
        ~TrackedIo();

        /**
         * @brief 获取用户处理器的关联执行器。
         * @return 关联执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /**
         * @brief 获取用户处理器的关联分配器。
         * @return 关联分配器。
         */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type;

        /**
         * @brief 获取用户处理器的关联取消槽。
         * @return 关联取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type;

        /**
         * @brief 原样交付首次 I/O 结果。
         * @param Result 实际字节数和失败原因。
         * @details 处理器返回或抛异常后标记预约已返回。
         */
        auto operator()(Prism::IoResult Result)
            -> void;

    private:
        /** @brief 持有至完成处理器退出的活动预约。 */
        IoActivity::Operation Operation_;
        /** @brief 尚未交付的用户处理器。 */
        IoCallback Handler_;
        /** @brief 是否已经取得首次结果的交付权。 */
        std::atomic_bool Returned_{false};
    };
} // namespace Prism::Transport::Detail
