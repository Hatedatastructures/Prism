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
     * @brief 由 ECHConfig 与私钥构造密钥容器。
     * @param PrivateKey 32 字节 X25519 私钥，调用期间保持有效。
     * @param EchConfig 单个序列化 ECHConfig，调用期间保持有效。
     * @return 成功返回拥有密钥的句柄，构造失败返回空句柄。
     */
    [[nodiscard]] auto MakeEchKeys(std::span<const std::uint8_t, PrivateKeyLen> PrivateKey,
        std::span<const std::uint8_t> EchConfig)
        -> EchKeys;

} // namespace Prism::Ech::Detail
