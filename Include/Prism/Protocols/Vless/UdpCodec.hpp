/**
 * @file UdpCodec.hpp
 * @brief VLESS 普通 UDP 唯一长度分帧。
 * @details 两字节大端长度后接载荷。
 * @note 目标地址来自 UDP 握手，不在此帧中。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <vector>

namespace Prism::Vless
{
    /** @brief 保存普通 UDP 编解码或帧读取失败及相关进度。 */
    struct UdpFailure final
    {
        /** @brief 失败原因及可能的原生错误。 */
        Prism::Fault::Failure Cause;
        /** @brief 与失败操作相关的字节数；解析失败时为输入帧大小。 */
        std::size_t Transferred{0};
    };

    /** @brief 普通 UDP 操作的成功结果或失败原因。 */
    using UdpResult = std::expected<void, UdpFailure>;

    /**
     * @brief 编码一条普通 VLESS UDP 数据报。
     * @tparam Alloc 输出缓冲使用的分配器类型。
     * @param Payload 借用的载荷；空载荷合法。
     * @param[out] Output 成功时替换为长度前缀和载荷；载荷过大时保持原内容。
     * @return 成功无值；载荷超过 65535 字节时返回 OversizedMsg。
     */
    template <typename Alloc>
    [[nodiscard]] inline auto BuildUdpPkt(
        std::span<const std::uint8_t> Payload,
        std::vector<std::uint8_t, Alloc>& Output)
        -> UdpResult
    {
        if (Payload.size() > std::numeric_limits<std::uint16_t>::max())
        {
            return std::unexpected(UdpFailure{
                {Prism::Fault::Code::OversizedMsg}, 0});
        }

        Output.clear();
        Output.reserve(Payload.size() + 2U);
        const auto Length = static_cast<std::uint16_t>(Payload.size());
        Output.push_back(static_cast<std::uint8_t>(Length >> 8U));
        Output.push_back(static_cast<std::uint8_t>(Length & 0xFFU));
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return {};
    }

    /**
     * @brief 校验完整长度帧并返回载荷视图。
     * @param Frame 借用的帧字节，须在使用返回视图期间保持有效。
     * @param[out] Payload 成功时指向 Frame 中的载荷；失败时不修改。
     * @return 成功无值；长度不匹配或帧头不足时返回 BadMessage。
     */
    [[nodiscard]] auto ParseUdpPkt(
        const std::span<const std::uint8_t> Frame,
        std::span<const std::uint8_t>& Payload)
        -> UdpResult;
} // namespace Prism::Vless
