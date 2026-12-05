/**
 * @file AuthCodec.hpp
 * @brief SOCKS5 RFC 1929 用户名/密码 wire 编解码
 * @details 仅处理认证子协商消息。
 * @note 认证策略和账户生命周期由 Conn 与上层认证器处理。
 */

#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

namespace Prism::Socks5
{

    /**
     * @brief 编码 RFC 1929 用户名/密码请求并覆盖复用缓冲。
     * @tparam Alloc 输出向量的分配器类型。
     * @param User 用户名
     * @param Password 密码
     * @param Output 覆盖写入的输出缓冲；任一字段超过 255 字节时清空，不生成截断字段。
     */
    template <typename Alloc>
    inline auto BuildUserpass(std::string_view User, std::string_view Password,
                              std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (User.size() > 0xFF || Password.size() > 0xFF)
        {
            return;
        }
        Output.reserve(2 + User.size() + 1 + Password.size());
        Output.push_back(0x01);
        Output.push_back(static_cast<std::uint8_t>(User.size()));
        Output.insert(Output.end(), User.begin(), User.end());
        Output.push_back(static_cast<std::uint8_t>(Password.size()));
        Output.insert(Output.end(), Password.begin(), Password.end());
    }

    /**
     * @brief 解析 RFC 1929 用户名/密码响应
     * @param Data 响应 wire
     * @return 数据不足返回 NeedMore，版本无效返回 BadMagic；状态为 0 时返回 None，否则返回 BadAuth。
     */
    [[nodiscard]] auto ParseUserpassReply(std::span<const std::uint8_t> Data)
        -> Error;

} // namespace Prism::Socks5
