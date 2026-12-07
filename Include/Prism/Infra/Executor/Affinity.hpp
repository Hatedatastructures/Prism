/** @file Affinity.hpp
 * @brief 回调执行器亲和性约束。
 */
#pragma once

#include <cstdint>

namespace Prism::Executor
{

    /**
     * @brief 回调声明的执行器亲和性。
     * @details 此枚举本身不调度回调。
     */
    enum class Affinity : std::uint8_t
    {
        /** @brief 未指定特定执行器亲和性。 */
        Any,
        /** @brief 声明调用方执行器亲和性。 */
        Caller,
        /** @brief 声明进程执行器亲和性。 */
        Process,
        /** @brief 声明工作线程执行器亲和性。 */
        Worker,
        /** @brief 声明会话执行器亲和性。 */
        Session,
        /** @brief 声明流执行器亲和性。 */
        Stream,
        /** @brief 声明控制执行器亲和性。 */
        Control,
    };

    /** @brief 执行器亲和性的命名别名。 */
    using ExecutorAffinity = Affinity;

} // namespace Prism::Executor

namespace Prism
{

    /** @brief 执行器亲和性的公开别名。 */
    using ExecutorAffinity = Executor::Affinity;

} // namespace Prism
