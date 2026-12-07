/**
 * @file RegAccess.hpp
 * @brief 既有任务身份边界用例的私有准入夹具。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>

#include <cstdint>

namespace Prism::Lifecycle
{
    /**
     * @brief 为测试提供任务身份序列的友元访问。
     * @details 交换身份序列时须独占该序列。
     * @note 固定种子后可并发分配；所有任务和排空结束后须恢复原值。
     */
    class RegAccess final
    {
    public:
        /**
         * @brief 原子交换下一个任务身份。
         * @param Next 新的身份值；零表示身份已耗尽。
         * @return 交换前的身份值，供测试结束后恢复。
         */
        [[nodiscard]] static auto ExchangeNextId(const std::uint64_t Next) noexcept
            -> std::uint64_t
        {
            return TaskRegistry::NextTaskId_.exchange(Next);
        }
    };
} // namespace Prism::Lifecycle
