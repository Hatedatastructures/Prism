/**
 * @file StreamOpts.hpp
 * @brief 多路复用虚拟流的标识、预算和任务上下文。
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include <Prism/Lifecycle/Task/State.hpp>

namespace Prism::Mux
{
    /** @brief 单条真实 wire stream 的标识、预算与任务父上下文。 */
    struct StreamOptions final
    {
        /** @brief 流标识。 */
        std::uint32_t Id;
        /** @brief 接收队列的字节上限；零表示不限制。 */
        std::size_t MaxRxBytes{0};
        /** @brief 终止任务使用的父上下文。 */
        Prism::Lifecycle::TaskContext Context;
    };

} // namespace Prism::Mux
