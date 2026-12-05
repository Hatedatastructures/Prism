/**
 * @file AuthHeader.hpp
 * @brief VMess AEAD 认证头密封与打开
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Vmess/AuthId.hpp>

namespace Prism::Vmess
{

    using RandomSource = std::function<int(std::uint8_t*, int)>;

    /**
     * @brief 认证头密封输入
     */
    struct AuthHeaderInput
    {
        /** @brief 借用的请求头明文。 */
        std::span<const std::uint8_t> Body;
        /** @brief AuthID 时间戳，单位为 UTC 秒。 */
        std::int64_t TimeSec{0};
        /** @brief 借用的 4 字节 AuthID 随机值。 */
        std::span<const std::uint8_t, 4> random;
    };

    /**
     * @brief 密封 AEAD 认证头
     * @param CmdKey 16 字节 cmdKey
     * @param Input 认证头输入；内部视图须在调用期间有效。
     * @param Source 生成 8 字节 nonce 的随机源；为空时使用默认随机源。
     * @return 认证头字节；长度超限、随机数或加密失败时返回空数组。
     */
    [[nodiscard]] auto SealAuthHeader(std::span<const std::uint8_t, 16> CmdKey, const AuthHeaderInput& Input,
                                      const RandomSource& Source)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 使用默认随机源密封 AEAD 认证头。
     * @param CmdKey 16 字节 cmdKey。
     * @param Input 认证头输入；内部视图须在调用期间有效。
     * @return 认证头字节；长度超限、随机数或加密失败时返回空数组。
     */
    [[nodiscard]] auto SealAuthHeader(std::span<const std::uint8_t, 16> CmdKey, const AuthHeaderInput& Input)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 打开 AEAD 认证头
     * @param CmdKey 16 字节 cmdKey
     * @param Header 认证头
     * @param[out] Output 成功时接收明文载荷；失败时保持原值。
     * @return 成功返回 None；数据不足或认证失败时返回对应错误。
     */
    [[nodiscard]] auto OpenAuthHeader(std::span<const std::uint8_t, 16> CmdKey,
                                      std::span<const std::uint8_t> Header, std::vector<std::uint8_t>& Output)
        -> Error;

} // namespace Prism::Vmess
