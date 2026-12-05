/**
 * @file AuthId.hpp
 * @brief VMess UUID、cmdKey 与 AuthID。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <Prism/Protocols/Vmess/AuthKdf.hpp>
#include <Prism/Foundation/Error.hpp>

namespace Prism::Vmess
{

    namespace detail
    {

        /**
         * @brief 解码一个十六进制字符。
         * @param Character 待解码的字符。
         * @return 数值 0 至 15；字符无效时返回 -1。
         */
        [[nodiscard]] auto HexNibble(const char Character) noexcept
            -> int;

        /**
         * @brief CRC32-IEEE 校验
         * @param Data 输入数据
         * @return CRC32 值
         */
        [[nodiscard]] auto Crc32(std::span<const std::uint8_t> Data)
            -> std::uint32_t;

        /**
         * @brief 时间戳编码（大端 8 字节）
         * @param Ts 时间戳（秒）
         * @return 大端 8 字节
         */
        [[nodiscard]] auto EncodeTimestamp(std::int64_t Ts)
            -> std::array<std::uint8_t, 8>;

    } // namespace detail

    /**
     * @brief 由 UUID 16 字节派生 cmdKey
     * @param Uuid 16 字节 UUID 原始字节
     * @return 16 字节 cmdKey
     */
    [[nodiscard]] auto CmdKeyFromUuid(std::span<const std::uint8_t, 16> Uuid)
        -> std::array<std::uint8_t, 16>;

    /**
     * @brief 解析 36 字符 UUID 字符串为 16 字节
     * @param Uuid UUID 字符串
     * @param[out] Output 接收解析出的 16 字节；失败时可能部分写入。
     * @return 成功返回 true，格式或字符无效时返回 false。
     */
    [[nodiscard]] auto ParseUuid(std::string_view Uuid, std::span<std::uint8_t, 16> Output)
        -> bool;

    /**
     * @brief 构造标准 VMess AuthID
     * @param CmdKey 16 字节 cmdKey
     * @param TimeSec UTC 秒
     * @param RandomBytes 4 字节随机数
     * @return 加密后的 16 字节 AuthID
     */
    [[nodiscard]] auto CreateAuthId(std::span<const std::uint8_t, 16> CmdKey, std::int64_t TimeSec,
                                    std::span<const std::uint8_t, 4> RandomBytes)
        -> std::array<std::uint8_t, 16>;

    /**
     * @brief 复核 AuthID 校验字段和时间窗口。
     * @param CmdKey 借用的 16 字节命令密钥。
     * @param AuthId 借用的 16 字节认证标识。
     * @return 校验成功返回 None；校验或时间检查失败时返回 BadAuth。
     */
    [[nodiscard]] auto ValidateAuthId(std::span<const std::uint8_t, 16> CmdKey,
                                      std::span<const std::uint8_t, 16> AuthId)
        -> Error;

} // namespace Prism::Vmess
