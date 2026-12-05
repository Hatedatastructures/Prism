/** @file Domain.hpp
 * @brief 内存资源的逻辑作用域标识。
 */
#pragma once

#include <cstdint>

namespace Prism::Memory
{

    /** @brief 值语义内存域，不携带资源所有权。 */
    enum class Domain : std::uint8_t
    {
        /** @brief 全局内存域。 */
        Global,
        /** @brief 进程内存域，与 Global 使用相同枚举值。 */
        Process = Global,
        /** @brief 工作单元内存域。 */
        Worker,
        /** @brief 会话内存域。 */
        Session,
        /** @brief 流内存域。 */
        Stream,
        /** @brief 请求内存域。 */
        Request,
        /** @brief 快照内存域。 */
        Snapshot,
    };

    /** @brief 内存域的命名别名。 */
    using MemoryDomain = Domain;

} // namespace Prism::Memory

namespace Prism
{

    /** @brief 内存域的公开别名。 */
    using MemoryDomain = Memory::Domain;

} // namespace Prism
