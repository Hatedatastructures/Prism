/**
 * @file PostCode.hpp
 * @brief worker 命令交付的唯一公开结果。
 */
#pragma once

#include <cstdint>
#include <functional>

namespace Prism::Runtime
{
    /**
     * @brief 工作线程命令的提交结果。
     * @details Accepted 只表示命令已入队。
     * @note 停止时可能释放未执行的闭包；资源最终关闭仍归实际 owner。
     */
    enum class WorkerDispatchResult : std::uint8_t
    {
        /** @brief 命令已进入队列，尚不表示执行完成。 */
        Accepted,
        /** @brief 固定容量队列没有可用槽位。 */
        Full,
        /** @brief 队列已关闭，命令未被接收。 */
        Closed,
        /** @brief 工作线程已停止接收命令或不存在。 */
        WorkerUnavailable,
        /** @brief 命令的配置代次未被工作线程接受。 */
        GenerationRejected,
    };

    /** @brief 按值持有的工作线程命令；拒绝时不执行，执行异常由工作线程记录并隔离。 */
    using WorkerDispatchCommand = std::function<void()>;
} // namespace Prism::Runtime
