/**
 * @file EchKey.hpp
 * @brief ECH 密钥生成与 TLS 密钥容器构造。
 * @details 使用 BoringSSL 生成或恢复密钥。
 */

#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Memory/Container.hpp>

#include <openssl/ssl.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::Ech::Detail
{

    /** @brief X25519 私钥长度，以字节计。 */
    inline constexpr std::size_t PrivateKeyLen = 32;

    /** @brief 独占持有的 BoringSSL ECH 密钥容器。 */
    using EchKeys = std::unique_ptr<SSL_ECH_KEYS, decltype(&SSL_ECH_KEYS_free)>;

    /**
     * @struct EchKeypair
     * @brief 生成的 ECH 私钥和配置。
     */
    struct EchKeypair
    {
        /** @brief X25519 私钥字节。 */
        std::array<std::uint8_t, PrivateKeyLen> PrivateKey{};
        /** @brief 单个序列化 ECHConfig。 */
        std::vector<std::uint8_t> EchConfig;
        /** @brief 带长度前缀的 ECHConfigList。 */
        std::vector<std::uint8_t> EchConfigList;
    };

    /**
     * @brief 从 ECH 私钥生成配置所需的参数。
     * @details 借用对象须在调用期间保持有效。
     */
    struct KeypairParameters
    {
        /** @brief 借用的 X25519 私钥字节。 */
        std::span<const std::uint8_t, PrivateKeyLen> PrivateKey;
        /** @brief 借用的公开域名。 */
        std::string_view PublicName;
        /** @brief 客户端填充使用的最大名称长度。 */
        std::size_t MaxNameLen;
        /** @brief 接收私钥和配置的对象。 */
        EchKeypair& Out;
    };

    /**
     * @brief 生成新的 ECH 私钥和配置。
     * @param PublicName 公开域名，调用期间保持有效。
     * @param MaxNameLen 影响客户端填充的最大名称长度。
     * @param[out] Output 接收私钥和配置；失败时可能部分更新。
     * @return 成功返回 Success；生成或构建失败返回相应错误。
     */
    [[nodiscard]] auto GenerateKeypair(std::string_view PublicName, std::size_t MaxNameLen,
        EchKeypair& Output)
        -> Prism::Fault::Code;

    /**
     * @brief 由私钥生成 ECHConfig。
     * @param Params 私钥、公开域名和输出对象，调用期间保持有效。
     * @return 成功返回 Success；密钥或配置生成失败返回相应错误。
     * @note 输出可能在失败时部分更新；生成的配置使用 ID 0。
     */
    [[nodiscard]] auto KeypairFromPrivate(const KeypairParameters& Params)
        -> Prism::Fault::Code;

    /**
     * @brief 由 ECHConfig 与私钥构造密钥容器。
     * @param PrivateKey 32 字节 X25519 私钥，调用期间保持有效。
     * @param EchConfig 单个序列化 ECHConfig，调用期间保持有效。
     * @return 成功返回拥有密钥的句柄，构造失败返回空句柄。
     */
    [[nodiscard]] auto MakeEchKeys(std::span<const std::uint8_t, PrivateKeyLen> PrivateKey,
        std::span<const std::uint8_t> EchConfig)
        -> EchKeys;

} // namespace Prism::Ech::Detail
