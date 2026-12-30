/**
 * @file Request.hpp
 * @brief 载体读、写和半关闭请求的内部值类型。
 */
#pragma once

#include <cstddef>
#include <span>
#include <variant>

namespace Prism::Transport::Detail
{
    /** @brief 保存读取缓冲及是否要求完整读取。 */
    struct ReadRequest final
    {
        /** @brief 借用的接收缓冲。 */
        std::span<std::byte> Buffer;
        /** @brief 是否要求填满缓冲。 */
        bool Exact;
    };

    /** @brief 保存写入缓冲及是否要求完整写入。 */
    struct WriteRequest final
    {
        /** @brief 借用且须保持不变的输入缓冲。 */
        std::span<const std::byte> Buffer;
        /** @brief 是否要求写完缓冲。 */
        bool Exact;
    };

    /** @brief 标记一次写半关闭请求。 */
    struct ShutdownRequest final
    {
    };

    /** @brief 区分读、写和写半关闭的私有操作请求。 */
    using IoRequest = std::variant<ReadRequest, WriteRequest, ShutdownRequest>;
} // namespace Prism::Transport::Detail
