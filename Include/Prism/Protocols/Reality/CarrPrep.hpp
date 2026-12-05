/**
 * @file CarrPrep.hpp
 * @brief Reality 服务端 carrier secret 的协议内准备接口。
 */
#pragma once

#include <Prism/Protocols/Reality/CarrTypes.hpp>

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Reality
{
    /** @brief 表示服务端认证材料准备失败的原因。 */
    enum class CarrierPreparationError : std::uint8_t
    {
        /** @brief 未提供私钥。 */
        MissingPrivateKey,
        /** @brief 私钥无法解析为 32 字节。 */
        InvalidPrivateKey,
        /** @brief 未提供短 ID 列表。 */
        MissingShortIds,
        /** @brief 短 ID 不是有效的十六进制表示。 */
        InvalidShortId,
    };

    /** @brief 借用服务端认证配置的文本输入。 */
    struct CarrierPreparationRequest final
    {
        /** @brief Base64url 编码的 X25519 私钥。 */
        std::string_view PrivateKey;
        /** @brief 十六进制短 ID 列表，每项最多 8 字节。 */
        std::span<const std::string> ShortIds;
        /** @brief 允许的服务端名称列表，空列表不限制名称。 */
        std::span<const std::string> ServerNames;
    };

    /**
     * @brief 校验并复制 Reality 服务端认证材料。
     * @param Request 借用的文本配置，调用期间保持有效。
     * @return 成功返回拥有材料的配置，失败返回对应的准备错误。
     */
    [[nodiscard]] auto PrepareCarrier(CarrierPreparationRequest Request)
        -> std::expected<PreparedConfig, CarrierPreparationError>;
} // namespace Prism::Reality
