/**
 * @file X25519.hpp
 * @brief X25519 值结果与密钥对生成。
 * @details 输入借用至同步调用返回。
 */
#pragma once

#include <Prism/Foundation/Utility/Crypto/Operation.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

namespace Prism::Crypto
{
    /** @brief X25519 密钥字节数。 */
    constexpr std::size_t X25519Klen = 32;
    /** @brief X25519 共享秘密字节数。 */
    constexpr std::size_t X25519Slen = 32;
    /** @brief Ed25519 公钥字节数。 */
    constexpr std::size_t Ed25519Klen = 32;
    /** @brief Ed25519 完整私钥字节数，包含种子与公钥。 */
    constexpr std::size_t Ed25519Plen = 64;

    /** @brief 调用者拥有的 X25519 私钥与公钥，最终秘密擦除由调用者负责。 */
    struct X25519Keypair final
    {
        /** @brief 私钥标量。 */
        std::array<std::uint8_t, X25519Klen> PrivateKey{};
        /** @brief 对应公钥。 */
        std::array<std::uint8_t, X25519Klen> PublicKey{};
    };

    /** @brief 调用者拥有的 Ed25519 完整私钥与公钥，私钥擦除由调用者负责。 */
    struct Ed25519Keypair final
    {
        /** @brief 包含种子与公钥的完整私钥。 */
        std::array<std::uint8_t, Ed25519Plen> PrivateKey{};
        /** @brief 对应公钥。 */
        std::array<std::uint8_t, Ed25519Klen> PublicKey{};
    };

    /**
     * @brief 从私钥推导 X25519 公钥。
     * @param PrivateKey 调用期间借用的 32 字节私钥。
     * @return 成功返回公钥；输入长度无效时返回 InvalidArgument。
     * @note 原生 public_from_private 对合法长度不提供失败返回值。
     */
    [[nodiscard]] auto DerivePubkey(std::span<const std::uint8_t> PrivateKey)
        -> std::expected<std::array<std::uint8_t, X25519Klen>, Fault::Failure>;

    /**
     * @brief 使用随机源生成 X25519 密钥对。
     * @return 成功返回密钥对；随机源或公钥推导失败时返回错误，调用者负责擦除返回的私钥。
     * @details 临时私钥在返回时擦除。
     */
    [[nodiscard]] auto GenerateKeypair()
        -> std::expected<X25519Keypair, Fault::Failure>;

    /**
     * @brief 使用本方私钥和对端公钥派生 X25519 共享秘密。
     * @param PrivateKey 调用期间借用的 32 字节私钥。
     * @param PeerPubkey 调用期间借用的 32 字节对端公钥。
     * @return 成功返回非零共享秘密；长度无效返回 InvalidArgument，派生失败返回 Kexfail。
     *         调用者负责擦除返回的秘密。
     * @details 临时共享秘密在返回时擦除。
     */
    [[nodiscard]] auto X25519(std::span<const std::uint8_t> PrivateKey,
                              std::span<const std::uint8_t> PeerPubkey)
        -> std::expected<std::array<std::uint8_t, X25519Slen>, Fault::Failure>;
} // namespace Prism::Crypto
