/**
 * @file Codec.hpp
 * @brief Hysteria2 简化流请求和认证请求的编码。
 */

#pragma once


#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <Prism/Protocols/Hysteria2/Types.hpp>

namespace Prism::Hysteria2
{

    /**
     * @brief 构造简化 TCP 帧。
     * @param Destination 目标地址。
     * @param Payload 调用期间借用的载荷。
     * @return 拥有型帧字节；目标地址无效时返回空数组。
     */
    [[nodiscard]] auto BuildTcp(
        const Address &Destination,
        std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    // ==================== Auth（认证请求）合并 ====================

    /**
     * @brief 认证请求（HTTP/3 HEADERS 帧，首字节 0x01）
     * @param Password 认证密码
     * @return 认证请求字节；QPACK 或帧长度不足时返回空字符串
     */
    [[nodiscard]] auto MakeAuthRequest(std::string_view Password)
        -> std::string;

} // namespace Prism::Hysteria2
