/**
 * @file Wire.hpp
 * @brief DNS 传输 wire frame 的私有界限与构造声明。
 */
#pragma once

#include <Prism/Network/Dns/Upstream/Transport.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Network::Dns::Detail
{
    /** @brief 两字节长度前缀可表示的 DNS 帧载荷上限。 */
    inline constexpr std::size_t MaxFrameBytes = 65535;
    /** @brief DNS UDP 响应接收缓冲的字节数。 */
    inline constexpr std::size_t MaxUdpResponseBytes = 4096;

    /**
     * @brief 将 DNS wire 封装为两字节大端长度帧。
     * @param Wire 同步借用的 DNS 消息字节。
     * @return 成功返回自有帧；超长输入返回 message_size。
     */
    [[nodiscard]] auto MakeTcpFrame(std::span<const std::uint8_t> Wire)
        -> EcResult<std::vector<std::uint8_t>>;
} // namespace Prism::Network::Dns::Detail
