/**
 * @file Credential.hpp
 * @brief Trojan 密码凭据派生。
 * @details 将密码转换为摘要的十六进制表示。
 */

#pragma once

#include <Prism/Protocols/Proxy/Trojan/Types.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Trojan
{

    namespace Detail
    {

        /**
         * @brief 计算 SHA-224 摘要。
         * @param Data 借用的输入数据。
         * @return 28 字节摘要输出；底层计算失败不单独报告。
         */
        [[nodiscard]] auto Sha224(std::span<const std::uint8_t> Data)
            -> std::array<std::uint8_t, 28>;

    } // namespace Detail

    /**
     * @brief 计算密码凭据。
     * @param Password 借用的密码文本。
     * @return 56 字符的小写 SHA-224 十六进制输出。
     * @details 底层摘要失败不单独报告。
     */
    [[nodiscard]] auto Credential(std::string_view Password)
        -> std::string;

} // namespace Prism::Trojan
