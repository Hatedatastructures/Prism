/**
 * @file Base64.hpp
 * @brief Base64 构建与解析工具。
 */
#pragma once

#include <Prism/Infra/Memory/Container.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Crypto
{

    namespace Detail
    {

        /**
         * @brief 生成 Base64 解析查找表。
         * @return 按字节索引的 6 位值表；无效字符对应 255。
         */
        [[nodiscard]] constexpr auto DecodeTbl()
            -> std::array<std::uint8_t, 256>
        {
            std::array<std::uint8_t, 256> Table{};
            Table.fill(255);

            // A-Z -> 0-25
            for (std::size_t I = 0; I < 26; ++I)
            {
                Table[static_cast<std::size_t>('A' + I)] = static_cast<std::uint8_t>(I);
            }
            // a-z -> 26-51
            for (std::size_t I = 0; I < 26; ++I)
            {
                Table[static_cast<std::size_t>('a' + I)] = static_cast<std::uint8_t>(26 + I);
            }
            // 0-9 -> 52-61
            for (std::size_t I = 0; I < 10; ++I)
            {
                Table[static_cast<std::size_t>('0' + I)] = static_cast<std::uint8_t>(52 + I);
            }
            Table[static_cast<std::size_t>('+')] = 62;
            Table[static_cast<std::size_t>('/')] = 63;
            return Table;
        }

        /** @brief 编译期生成的 Base64 解析表。 */
        constexpr auto DecisionTable = DecodeTbl();
    } // namespace Detail

    /**
     * @brief 将 Base64 文本解析为字节字符串。
     * @param Input 调用期间借用的构建文本；忽略空白并接受 URL-safe 字符，过滤后长度须为 4 的倍数。
     * @return 解析字节；空输入、无效字符、长度或填充时返回空字符串。
     * @note 空输入和解析失败不能仅凭返回值区分。
     */
    [[nodiscard]] auto Base64Decode(std::string_view Input)
        -> std::string;

    namespace Detail
    {

        /**
         * @brief Base64 编码查找表
         */
        constexpr char EncodeTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                     "abcdefghijklmnopqrstuvwxyz"
                                     "0123456789+/";
    } // namespace Detail

    /**
     * @brief 将字节编码为标准 Base64 文本。
     * @param Input 调用期间借用的原始字节。
     * @return 带必要填充的构建字符串；空输入返回空字符串。
     */
    [[nodiscard]] auto Base64Encode(std::span<const std::uint8_t> Input)
        -> std::string;
} // namespace Prism::Crypto
