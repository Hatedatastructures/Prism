/**
 * @file ReqCodec.hpp
 * @brief VLESS 握手请求与响应 wire 编解码
 */

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Vless/AddrCodec.hpp>
#include <Prism/Protocols/Vless/Types.hpp>

namespace Prism::Vless
{

    /**
     * @brief 构造 VLESS 请求头字节并覆盖写入复用缓冲
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param RequestValue 请求头。
     * @param[out] Output 接收编码字节；输入无效时清空。
     * @note Mux 请求不写目标地址；TCP 和 UDP 的端口位于地址体之前。
     */
    template <typename Alloc>
    inline auto BuildRequest(
        const RequestHeader& RequestValue,
        std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (RequestValue.Version != ProtocolVersion || RequestValue.Addons.size() > 0xFF ||
            (RequestValue.Cmd != Command::Tcp && RequestValue.Cmd != Command::Udp &&
             RequestValue.Cmd != Command::Mux))
        {
            return;
        }
        const auto IsMux = RequestValue.Cmd == Command::Mux;
        if (IsMux)
        {
            Output.reserve(19U + RequestValue.Addons.size() + std::size_t{0U});
        }
        else
        {
            Output.reserve(22U + RequestValue.Addons.size() + RequestValue.Target.Host.size());
        }
        Output.push_back(RequestValue.Version);
        Output.insert(Output.end(), RequestValue.Uuid.begin(), RequestValue.Uuid.end());
        Output.push_back(static_cast<std::uint8_t>(RequestValue.Addons.size()));
        Output.insert(Output.end(), RequestValue.Addons.begin(), RequestValue.Addons.end());
        Output.push_back(static_cast<std::uint8_t>(RequestValue.Cmd));
        if (IsMux)
        {
            return;
        }
        Output.push_back(static_cast<std::uint8_t>((RequestValue.Target.Port >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(RequestValue.Target.Port & 0xFF));
        if (!Detail::EncodeAddressBody(RequestValue.Target, Output))
        {
            Output.clear();
        }
    }

    /**
     * @brief 构造 VLESS 请求头字节
     * @param RequestValue 请求头
     * @return 请求头字节；非法输入返回空缓冲
     */
    [[nodiscard]] auto BuildRequest(const RequestHeader& RequestValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析 VLESS 请求头（增量）
     * @param Data 输入数据
     * @param[out] Output 输出请求头；失败时可能已部分写入。
     * @param[out] Consumed 成功时写入消耗字节数；失败时保持原值。
     * @return 成功返回 None；数据不足或内容无效时返回对应错误。
     */
    [[nodiscard]] auto ParseRequest(
        std::span<const std::uint8_t> Data,
        RequestHeader& Output,
        std::size_t& Consumed)
        -> Error;

    /**
     * @brief 估计推进请求解析所需的下一个边界。
     * @param Data 已有请求字节。
     * @return 需要的最小总字节数；无需更多字节或无法确定有效边界时返回零。
     */
    [[nodiscard]] auto NextRequestBoundary(std::span<const std::uint8_t> Data) noexcept
        -> std::size_t;

    /**
     * @brief 构造响应字节（固定 2 字节）
     * @return [Version 0x00][Addons Length 0x00]
     */
    [[nodiscard]] inline constexpr auto MakeResponse()
        -> std::array<std::uint8_t, 2>
    {
        return {ProtocolVersion, 0x00};
    }

} // namespace Prism::Vless
