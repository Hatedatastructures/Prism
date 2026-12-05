/**
 * @file SecretWipe.hpp
 * @brief 借用秘密缓冲区并在析构时擦除该范围。
 */
#pragma once

#include <cstdint>
#include <span>

namespace Prism::Crypto
{
    /**
     * @brief 借用秘密缓冲并在析构时擦除，不拥有内存且不可复制或转移。
     * @details 输入须存活至本对象析构。
     * @note 其他位置的秘密副本不由本对象擦除。
     */
    class SecretWipe final
    {
    public:
        /**
         * @brief 借用待擦除的秘密字节。
         * @param Bytes 调用方持有的可写缓冲，须存活至本对象析构。
         */
        explicit SecretWipe(const std::span<std::uint8_t> Bytes) noexcept : Bytes_(Bytes)
        {
        }

        /** @brief 禁止复制擦除责任。 @param 1 被禁止复制的作用域。 */
        SecretWipe(const SecretWipe&) = delete;

        /** @brief 禁止复制赋值。 @param 1 被禁止复制的作用域。 @return 此操作已禁用。 */
        auto operator=(const SecretWipe&)
            -> SecretWipe& = delete;

        /** @brief 使用 OPENSSL_cleanse 擦除借用的字节。 */
        ~SecretWipe();

    private:
        /** @brief 调用方持有的秘密字节。 */
        std::span<std::uint8_t> Bytes_;
    };
} // namespace Prism::Crypto
