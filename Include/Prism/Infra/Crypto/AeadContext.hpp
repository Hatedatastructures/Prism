/**
 * @file AeadContext.hpp
 * @brief BoringSSL AEAD 加解密及 Nonce 状态管理。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

// 前向声明，避免暴露 OpenSSL 头文件（BoringSSL 真实类型名，C 结构体保持生态命名）
struct evp_aead_ctx_st;

namespace Prism::Crypto
{

    /**
     * @enum AeadCipher
     * @brief AEAD 加密算法及其密钥、Nonce 长度。
     */
    enum class AeadCipher : std::uint8_t
    {
        /** @brief AES-128-GCM，16 字节密钥，12 字节 Nonce */
        Aes128Gcm,
        /** @brief AES-256-GCM，32 字节密钥，12 字节 Nonce */
        Aes256Gcm,
        /** @brief ChaCha20-Poly1305，32 字节密钥，12 字节 Nonce */
        Chacha20Poly1305,
        /** @brief XChaCha20-Poly1305，32 字节密钥，24 字节 Nonce */
        Xchacha20Poly1305
    };

    /**
     * @struct SealInput
     * @brief 显式 Nonce 加密参数，所有缓冲均在调用期间借用。
     */
    struct SealInput
    {
        /** @brief 接收密文和 tag 的缓冲，至少容纳明文长度加 TagLength 字节。 */
        std::span<std::uint8_t> Out;
        /** @brief 待加密的明文。 */
        std::span<const std::uint8_t> Plaintext;
        /** @brief 显式 Nonce，长度须与所选算法匹配。 */
        std::span<const std::uint8_t> Nonce;
        /** @brief 可选的附加认证数据。 */
        std::span<const std::uint8_t> AdditionalData;
    };

    /**
     * @struct OpenInput
     * @brief 显式 Nonce 解密参数，所有缓冲均在调用期间借用。
     */
    struct OpenInput
    {
        /** @brief 接收明文的缓冲，至少容纳密文长度减去 TagLength 字节。 */
        std::span<std::uint8_t> Out;
        /** @brief 待解密的密文及其 tag。 */
        std::span<const std::uint8_t> Ciphertext;
        /** @brief 显式 Nonce，长度须与所选算法匹配。 */
        std::span<const std::uint8_t> Nonce;
        /** @brief 可选的附加认证数据。 */
        std::span<const std::uint8_t> AdditionalData;
    };

    /**
     * @class AeadContext
     * @brief 持有 BoringSSL AEAD 上下文及内部 Nonce，可移动但不可复制。
     * @details 自动模式成功后按小端序递增 Nonce。
     * @note 本地参数检查失败不写输出；底层操作失败时输出状态不作保证。
     *       底层成功但输出长度异常时清零整个输出缓冲。
     *       调用方须保证同一密钥的加密 Nonce 唯一；新上下文从零开始，显式模式不检查复用。
     *       自动模式共用 Nonce 状态，调用方须串行使用。
     */
    class AeadContext
    {
    public:
        /**
         * @brief 初始化 AEAD 上下文和全零 Nonce。
         * @param Cipher 加密算法。
         * @param Key 调用期间借用的密钥，长度须与算法匹配。
         * @details 初始化失败时后续操作返回 CryptoError。
         */
        explicit AeadContext(AeadCipher Cipher, std::span<const std::uint8_t> Key);

        /** @brief 释放 BoringSSL AEAD 上下文。 */
        ~AeadContext() noexcept;

        /**
         * @brief 禁止复制构造。
         * @param 1 被禁止复制的上下文。
         */
        AeadContext(const AeadContext&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的上下文。
         * @return 此操作已禁用。
         */
        auto operator=(const AeadContext&) -> AeadContext& = delete;

        /**
         * @brief 移交 AEAD 上下文和 Nonce 状态。
         * @param Other 移出上下文的对象；移出后不能执行加解密。
         */
        AeadContext(AeadContext&& Other) noexcept;

        /**
         * @brief 释放当前上下文并接管另一对象的状态。
         * @param Other 移出上下文的对象；自赋值时无操作。
         * @return 当前对象的引用。
         */
        auto operator=(AeadContext&& Other) noexcept -> AeadContext&;

        /**
         * @brief 使用内部 Nonce 加密明文。
         * @param Out 输出缓冲，至少容纳明文长度加 TagLength 字节。
         * @param Plaintext 调用期间借用的明文。
         * @param AdditionalData 调用期间借用的附加认证数据。
         * @return 成功返回 Success；上下文、Nonce、容量或加密失败返回 CryptoError。
         * @details 成功且输出长度正确后递增 Nonce。
         */
        [[nodiscard]] auto Seal(std::span<std::uint8_t> Out, std::span<const std::uint8_t> Plaintext,
            std::span<const std::uint8_t> AdditionalData = {})
            -> Fault::Code;

        /**
         * @brief 使用内部 Nonce 认证并解密密文。
         * @param Out 输出缓冲，至少容纳密文长度减去 TagLength 字节。
         * @param Ciphertext 调用期间借用的密文和 tag；短于 tag 时拒绝。
         * @param AdditionalData 调用期间借用的附加认证数据。
         * @return 成功返回 Success；上下文、Nonce、容量或解密失败返回 CryptoError。
         * @details 成功且输出长度正确后递增 Nonce。
         */
        [[nodiscard]] auto Open(std::span<std::uint8_t> Out, std::span<const std::uint8_t> Ciphertext,
            std::span<const std::uint8_t> AdditionalData = {})
            -> Fault::Code;

        /**
         * @brief 使用显式 Nonce 加密明文。
         * @param Input 调用期间借用的输出、明文、Nonce 和附加数据。
         * @return 成功返回 Success；参数或加密失败返回 CryptoError。
         * @details 不修改内部 Nonce。
         * @note 调用方负责避免同一密钥下的 Nonce 重复。
         */
        [[nodiscard]] auto Seal(SealInput Input)
            -> Fault::Code;

        /**
         * @brief 使用显式 Nonce 认证并解密密文。
         * @param Input 调用期间借用的输出、密文、Nonce 和附加数据。
         * @return 成功返回 Success；参数或解密失败返回 CryptoError。
         * @details 不修改内部 Nonce。
         */
        [[nodiscard]] auto Open(OpenInput Input)
            -> Fault::Code;

        /**
         * @brief AEAD tag 长度（固定 16 字节）
         * @details 所有支持的 AEAD 算法均使用 16 字节 tag。
         * @return std::size_t 始终返回 16
         */
        [[nodiscard]] static constexpr auto TagLength() noexcept
            -> std::size_t
        {
            return 16;
        }

        /**
         * @brief 获取当前 Nonce 长度。
         * @return GCM 和 ChaCha20 为 12 字节，XChaCha20 为 24 字节；无法识别算法时为默认 12 字节。
         * @note 返回长度不代表上下文初始化成功。
         */
        [[nodiscard]] auto NonceLength() const noexcept
            -> std::size_t
        {
            return NonceLen_;
        }

        /**
         * @brief 借用当前 Nonce 数组。
         * @return 数组引用；前 NonceLength 字节有效，引用不超过本对象的生命周期。
         * @note 自动模式成功后数组内容会改变。
         */
        [[nodiscard]] auto Nonce() const noexcept
            -> const std::array<std::uint8_t, 24>&
        {
            return Nonce_;
        }

        /**
         * @brief 计算 Seal 输出缓冲区所需大小。
         * @param PlaintextLen 明文长度，单位为字节。
         * @return 明文与 tag 长度之和；溢出时返回 size_t 最大值。
         */
        [[nodiscard]] static constexpr auto SealSize(std::size_t PlaintextLen) noexcept
            -> std::size_t
        {
            constexpr auto MaxSize = std::numeric_limits<std::size_t>::max();
            if (PlaintextLen > MaxSize - TagLength())
            {
                return MaxSize;
            }
            return PlaintextLen + TagLength();
        }

        /**
         * @brief 计算 Open 输出缓冲区所需大小。
         * @param CiphertextLen 密文长度，包含 tag，单位为字节。
         * @return 长度不少于 tag 时返回两者之差，否则返回零；Open 会拒绝短于 tag 的输入。
         */
        [[nodiscard]] static constexpr auto OpenSize(std::size_t CiphertextLen) noexcept
            -> std::size_t
        {
            if (CiphertextLen >= TagLength())
            {
                return CiphertextLen - TagLength();
            }
            return 0;
        }

    private:
        /**
         * @brief 安全清除输出缓冲区
         * @param Out 待清除的输出
         */
        static auto ClearOutput(std::span<std::uint8_t> Out) noexcept
            -> void;

        /**
         * @brief 以小端序递增内部 Nonce。
         */
        auto IncrementNonce() noexcept
            -> void;

        /**
         * @brief 检测内部 Nonce 是否已达最大值。
         * @return 有效长度内的字节全为 0xFF 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsNonceExhausted() const noexcept
            -> bool;

        /**
         * @brief 清理内联上下文并擦除密钥状态。
         */
        auto ResetCtx() noexcept
            -> void;

        /**
         * @brief 获取指向内联 AEAD 上下文的可变指针。
         * @return 须仅在已初始化后调用；返回指向内联存储中活跃对象的指针。
         */
        [[nodiscard]] auto CtxPtr() noexcept
            -> evp_aead_ctx_st*;

        /**
         * @brief 获取指向内联 AEAD 上下文的只读指针。
         * @return 须仅在已初始化后调用；返回指向内联存储中活跃对象的指针。
         */
        [[nodiscard]] auto CtxPtr() const noexcept
            -> const evp_aead_ctx_st*;

        /** @brief 内联保存的 BoringSSL AEAD 上下文原始存储，避免堆分配。 */
        alignas(std::max_align_t) std::array<std::byte, 640> Storage_{};
        /** @brief 自动模式使用的 nonce 存储；前 NonceLen_ 字节有效。 */
        std::array<std::uint8_t, 24> Nonce_{}; // 当前 Nonce 值（最大 24 字节）
        /** @brief 构造时传入的密钥字节数；不表示上下文初始化成功。 */
        std::size_t KeyLength_{0}; // 密钥长度
        /** @brief 当前算法使用的 nonce 字节数；默认 12，XChaCha20 为 24。 */
        std::size_t NonceLen_{12}; // Nonce 长度（12 或 24 字节）
        /** @brief 内联 AEAD 上下文是否已成功初始化且尚未释放或移出。 */
        bool Initialized_{false};
    };

} // namespace Prism::Crypto
