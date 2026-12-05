/**
 * @file KeyDerive.hpp
 * @brief Shadowsocks 2022 BLAKE3 会话密钥派生。
 */

#pragma once

#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Shadowsocks2022
{

    /**
     * @brief 将会话子密钥派生到调用方缓冲区。
     * @param Psk 借用的预共享密钥。
     * @param Salt 借用的会话盐。
     * @param[out] Output 接收派生字节的缓冲区；为空时不写入。
     */
    auto SessionKey(std::span<const std::uint8_t> Psk, std::span<const std::uint8_t> Salt,
                    std::span<std::uint8_t> Output)
        -> void;

    /**
     * @brief 派生会话子密钥。
     * @param Psk 借用的预共享密钥。
     * @param Salt 借用的会话盐。
     * @param OutputLength 所需子密钥长度，单位为字节。
     * @return 拥有所需长度的子密钥；长度为零时返回空序列。
     */
    [[nodiscard]] auto SessionKey(std::span<const std::uint8_t> Psk, std::span<const std::uint8_t> Salt,
                                  std::size_t OutputLength = 16)
        -> std::vector<std::uint8_t>;

} // namespace Prism::Shadowsocks2022
