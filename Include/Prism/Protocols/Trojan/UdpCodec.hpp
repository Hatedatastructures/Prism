/**
 * @file UdpCodec.hpp
 * @brief Trojan UDP datagram framing
 * @details 帧含地址、长度、分隔符和载荷。
 * @note 长度字段后使用 CRLF 分隔载荷。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Trojan/AddrCodec.hpp>
#include <Prism/Protocols/Trojan/Types.hpp>

namespace Prism::Trojan
{

    /**
     * @brief 构造 Trojan UDP 帧并写入复用缓冲。
     * @tparam Alloc 输出向量的分配器类型。
     * @param Target 目标地址。
     * @param Payload UDP 载荷。
     * @param[out] Output 输出缓冲；地址无效或载荷过长时清空。
     */
    template <typename Alloc>
    inline auto BuildUdpPkt(const Address& Target, std::span<const std::uint8_t> Payload,
                            std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (Payload.size() > 0xFFFF)
        {
            return;
        }
        Output.reserve(Target.Host.size() + 12 + Payload.size());
        if (!EncodeAddress(Target, Output))
        {
            Output.clear();
            return;
        }
        Output.push_back(static_cast<std::uint8_t>((Payload.size() >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(Payload.size() & 0xFF));
        Output.push_back('\r');
        Output.push_back('\n');
        Output.insert(Output.end(), Payload.begin(), Payload.end());
    }

    /**
     * @brief 构造 Trojan UDP 帧
     * @param Target 目标地址
     * @param Payload UDP 载荷
     * @return UDP 帧字节；非法地址或过长载荷返回空缓冲
     */
    [[nodiscard]] auto BuildUdpPkt(const Address& Target, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析 Trojan UDP 帧。
     * @param Data 输入数据，使用输出视图期间须保持有效。
     * @param[out] Target 输出目标地址；失败时可能已部分修改。
     * @param[out] Payload 成功时接收借用 Data 的载荷视图；失败时不修改。
     * @return 成功返回 None，数据不足或格式无效时返回对应错误。
     */
    [[nodiscard]] auto ParseUdpPkt(std::span<const std::uint8_t> Data, Address& Target,
                                   std::span<const std::uint8_t>& Payload)
        -> Error;

} // namespace Prism::Trojan
