/**
 * @file ReqWire.hpp
 * @brief Shadowsocks 2022 请求固定头和变长头 wire helper。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

namespace Prism::Shadowsocks2022
{

    /**
     * @brief 构造固定头明文
     * @param Type 头类型（0x00 请求 / 0x01 响应）
     * @param TimeSec UTC 秒
     * @param VarLen 变长头长度
     * @return 11 字节明文
     */
    [[nodiscard]] auto ParseFixedHeader(std::uint8_t Type, std::uint64_t TimeSec, std::uint16_t VarLen)
        -> std::array<std::uint8_t, FixedHdrPlain>;

    /**
     * @brief 解析出的固定头字段
     */
    struct FixedHeader
    {
        /** @brief 请求或响应头类型。 */
        std::uint8_t Type{0};
        /** @brief 头部时间戳，单位为 UTC 秒。 */
        std::uint64_t TimeSec{0};
        /** @brief 变长头明文字节数。 */
        std::uint16_t VarLen{0};
    };

    /**
     * @brief 解析固定头明文
     * @param Data 11 字节明文
     * @param[out] Output 成功时接收固定头字段。
     * @return 成功返回 None；数据不足时返回 NeedMore。
     */
    [[nodiscard]] auto ParseFixedHeader(std::span<const std::uint8_t> Data, FixedHeader& Output)
        -> Error;

    /**
     * @brief 编码地址为字节（ATYP + ADDR + PORT 2B BE）
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param AddressValue 目标地址。
     * @param[in,out] Output 接收追加字节的缓冲。
     * @return 编码成功返回 true；地址无效时返回 false 且不追加字节。
     */
    template <typename Alloc>
    inline auto EncodeAddress(const Address& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        return Prism::Protocol::Common::EncodeAddress(AddressValue, Output);
    }

    /**
     * @brief 编码地址为独立字节序列
     * @param AddressValue 目标地址
     * @return 编码后的地址；地址无效时返回空数组。
     */
    [[nodiscard]] auto EncodeAddress(const Address& AddressValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析地址字节
     * @param Data 完整缓冲区
     * @param[out] Output 输出目标地址；失败时可能已部分写入。
     * @param[in,out] Offset 输入起始偏移；成功时指向地址末尾，失败时可能已推进。
     * @return 成功返回 None；数据不足或地址无效时返回对应错误。
     */
    [[nodiscard]] auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output, std::size_t& Offset)
        -> Error;

    /**
     * @brief 构造变长头明文（地址 + padding + 初始载荷）
     * @param AddressValue 目标地址
     * @param PaddingLength padding 长度
     * @param Payload 初始载荷（可空）
     * @return 变长头明文；地址无效或总长度超限时返回空数组。
     */
    [[nodiscard]] auto BuildVarHeader(const Address& AddressValue, std::uint16_t PaddingLength,
                                      std::span<const std::uint8_t> Payload = {})
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析变长头明文
     * @param Data 变长头明文
     * @param[out] Output 输出目标地址；失败时可能已部分写入。
     * @param[out] Payload 成功时接收剩余载荷视图；使用期间 Data 底层存储须保持有效。
     * @return 成功返回 None；数据不足或地址无效时返回对应错误。
     */
    [[nodiscard]] auto ParseVarHeader(std::span<const std::uint8_t> Data, Address& Output,
                                      std::span<const std::uint8_t>& Payload)
        -> Error;

} // namespace Prism::Shadowsocks2022
