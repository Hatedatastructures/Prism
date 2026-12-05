/**
 * @file ChunkMeta.hpp
 * @brief VMess 数据块长度字段和结束标记的判断。
 */
#pragma once

#include <Prism/Protocols/Vmess/ChunkCodec.hpp>

#include <cstddef>

namespace Prism::Vmess::detail
{
    /**
     * @brief 根据长度认证模式查询块头大小。
     * @param AuthenticatedLength 是否使用认证长度。
     * @return 长度字段占用的字节数。
     */
    [[nodiscard]] inline auto ChunkLengthBytes(bool AuthenticatedLength) noexcept
        -> std::size_t
    {
        if (AuthenticatedLength)
        {
            return 18;
        }
        return 2;
    }

    /**
     * @brief 检查已解码的块长度是否表示输入结束。
     * @param AuthenticatedLength 是否使用认证长度。
     * @param Length 已解码的长度值。
     * @return 是对应模式的结束标记时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsChunkEnd(bool AuthenticatedLength, std::size_t Length) noexcept
        -> bool
    {
        if (AuthenticatedLength)
        {
            return Length == AuthenticatedLengthEofMarker;
        }
        return Length == 0U;
    }
} // namespace Prism::Vmess::detail
