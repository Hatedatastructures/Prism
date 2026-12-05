/**
 * @file CarrTypes.hpp
 * @brief Reality 服务端认证材料和预读握手输入。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <array>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Reality
{

    /** @brief X25519 密钥长度，单位为字节。 */
    inline constexpr std::size_t KeyLen = 32;

    /** @brief 加密 SessionId 的长度，包含认证标签，单位为字节。 */
    inline constexpr std::size_t SessionIdAuthLen = 32;

    /** @brief 认证密钥派生使用的 HKDF 信息。 */
    inline constexpr char RealityInfo[] = "REALITY";

    /** @brief 短 ID 的最大长度，单位为字节。 */
    inline constexpr std::size_t MaxShortIdLen = 8;

    /** @brief Reality 服务端握手的 owning 冷材料。 */
    struct PreparedConfig final
    {
        /** @brief X25519 私钥。 */
        std::array<std::uint8_t, KeyLen> PrivateKey{};
        /** @brief 允许的短 ID，不足长度的文本输入在末尾补零。 */
        std::vector<std::array<std::uint8_t, MaxShortIdLen>> ShortIds;
        /** @brief 允许的服务端名称；空列表不限制名称。 */
        std::vector<std::string> ServerNames;
    };

    /** @brief 预读 ClientHello 后交给协议的请求；视图须保持有效至握手完成。 */
    struct PreparedRequest final
    {
        /** @brief 参与握手的入站载体共享句柄。 */
        Prism::SharedIoCarrier Inbound;
        /** @brief 按值持有的服务端认证材料。 */
        PreparedConfig Config;
        /** @brief ClientHello 的 32 字节随机数视图。 */
        std::span<const std::uint8_t> Random;
        /** @brief ClientHello 的加密 SessionId 视图。 */
        std::span<const std::uint8_t> SessionId;
        /** @brief ClientHello 的 X25519 公钥视图。 */
        std::span<const std::uint8_t> X25519Key;
        /** @brief 原始 ClientHello 握手消息视图。 */
        std::span<const std::uint8_t> RawMessage;
        /** @brief ClientHello 中的服务端名称视图。 */
        std::string_view ServerName;
    };
} // namespace Prism::Reality
