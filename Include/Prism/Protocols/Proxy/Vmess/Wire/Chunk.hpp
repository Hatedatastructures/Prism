/**
 * @file Chunk.hpp
 * @brief VMess 分块 AEAD 构建与解析与流状态机
 */

#pragma once

#include <Prism/Infra/Crypto/AeadContext.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/ShakeXof.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Vmess
{

    /** @brief AuthenticatedLength EOF sentinel；加上 16 字节 AEAD 开销后按 uint16 回绕为零。 */
    inline constexpr std::uint16_t AuthenticatedLengthEofMarker = 0xFFF0U;

    /**
     * @brief VMess 分块加密器（状态机）
     */
    class ChunkEncryptor
    {
    public:
        /** @brief 分块开销：2 长度、16 长度标签和 16 载荷标签字节。 */
        static constexpr std::size_t Overhead = 2 + 16 + 16;

        /**
         * @brief 构造标准 VMess 数据块构建器
         * @param Key 16 字节数据层密钥
         * @param Nonce 16 字节 request/response nonce
         * @param OptionsValue 请求头 option 位
         */
        explicit ChunkEncryptor(std::span<const std::uint8_t, 16> Key,
            std::span<const std::uint8_t, 16> Nonce, std::uint8_t OptionsValue);

        /**
         * @brief 加密一块数据
         * @param Plain 明文，长度不得超过 MaxChunkLen。
         * @param Out 输出（容量至少为 Plain.size() + Overhead）
         * @return 写入字节数（含块头）；失败、nonce 耗尽或 Finish 后返回零。
         * @details 成功推进本模式所需 nonce，耗尽即终态。
         */
        auto Seal(std::span<const std::uint8_t> Plain, std::span<std::uint8_t> Out)
            -> std::size_t;

        /**
         * @brief 写出流结束标记
         * @param Out 输出缓冲；认证长度模式至少 18 字节，否则至少 2 字节。
         * @return 写入的标记长度；缓冲不足、加密失败或已结束时返回零。
         * @details 成功后进入终态，缓冲不足不改变状态。
         */
        auto Finish(std::span<std::uint8_t> Out)
            -> std::size_t;

    private:
        /**
         * @brief 用指定 nonce 加密并认证一段明文。
         * @param Nonce 本次 AEAD 操作使用的 nonce。
         * @param Plain 调用期间借用的明文。
         * @param[out] Out 接收密文及认证标签的缓冲；长度须等于明文加标签。
         * @return 加密成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto SealChunk(std::span<const std::uint8_t> Nonce, std::span<const std::uint8_t> Plain,
            std::span<std::uint8_t> Out)
            -> bool;

        /**
         * @brief 检查是否启用认证长度模式。
         * @return 选项包含 AuthenticatedLength 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto UseAuthenticatedLength() const noexcept
            -> bool;

        /**
         * @brief 取得并推进下一段长度掩码。
         * @return 启用掩码时返回两字节掩码；未启用时返回零。
         */
        [[nodiscard]] auto NextMask()
            -> std::uint16_t;

        /** @brief 保存的数据层 AEAD 密钥。 */
        std::array<std::uint8_t, 16> Key_;
        /** @brief 用于构造分块 nonce 和长度掩码的种子。 */
        std::array<std::uint8_t, 16> NonceSeed_;
        /** @brief 认证长度模式下递增使用的 nonce。 */
        std::array<std::uint8_t, 12> LegacyNonce_;
        /** @brief 执行分块加密或解密的 AEAD 上下文。 */
        Prism::Crypto::AeadContext Aead_;
        /** @brief 控制长度认证和掩码的协议选项位。 */
        std::uint8_t Options_{static_cast<std::uint8_t>(Option::AuthenticatedLength)};
        /** @brief 非认证长度模式下的数据块 nonce 计数，超过 65535 时停用。 */
        std::uint32_t NonceCount_{0};
        /** @brief 启用分块掩码时使用的 SHAKE 输出流。 */
        std::optional<ShakeXof> MaskStream_;
        /** @brief 是否已写出或读到流结束标记。 */
        bool Finished_{false};
    };

    /**
     * @brief VMess 分块解密器（状态机，支持增量两步解析）
     * @details 识别结束标记后进入终态。
     */
    class ChunkDecryptor
    {
    public:
        /**
         * @brief 构造标准 VMess 数据块解析器
         * @param Key 16 字节数据层密钥
         * @param Nonce 16 字节 request/response nonce
         * @param OptionsValue 请求头 option 位
         */
        explicit ChunkDecryptor(std::span<const std::uint8_t, 16> Key,
            std::span<const std::uint8_t, 16> Nonce, std::uint8_t OptionsValue);

        /**
         * @brief 解析长度字段。
         * @param Head 认证长度模式至少 18 字节，否则至少 2 字节。
         * @return 认证长度模式返回明文长度或结束标记；其他模式返回密文长度或零长度结束标记；失败返回错误。
         */
        auto OpenLen(std::span<const std::uint8_t> Head)
            -> std::expected<std::size_t, Error>;

        /**
         * @brief 解密载荷字段
         * @param Data 载荷密文块（长度 + 16）
         * @param[out] Out 输出明文，容量至少为密文长度减去 16 字节标签。
         * @return 成功返回 None；数据不足、认证失败或已结束时返回对应错误。
         * @details 认证成功推进本模式所需 nonce，失败不推进。
         */
        auto OpenPayload(std::span<const std::uint8_t> Data, std::span<std::uint8_t> Out)
            -> Error;

        /**
         * @brief 解密一块完整数据
         * @param Data 完整密文块
         * @param[out] Out 输出明文；容量须至少覆盖解密后载荷。
         * @param[out] Consumed 输出消耗字节数；错误时为 0，成功结束标记时为头部长度。
         * @return 成功返回 None；数据不足、认证失败或已结束时返回对应错误。
         * @details 失败时恢复长度和载荷状态。
         */
        auto Open(std::span<const std::uint8_t> Data, std::span<std::uint8_t> Out, std::size_t& Consumed)
            -> Error;

    private:
        /**
         * @brief 用指定 nonce 验证并解密一段密文。
         * @param Nonce 本次 AEAD 操作使用的 nonce。
         * @param Cipher 调用期间借用的密文及认证标签。
         * @param[out] Out 接收明文的缓冲；长度须匹配密文载荷。
         * @return 验证和解密成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto OpenChunk(std::span<const std::uint8_t> Nonce,
            std::span<const std::uint8_t> Cipher, std::span<std::uint8_t> Out)
            -> bool;

        /**
         * @brief 检查是否启用认证长度模式。
         * @return 选项包含 AuthenticatedLength 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto UseAuthenticatedLength() const noexcept
            -> bool;

        /**
         * @brief 取得并推进下一段长度掩码。
         * @return 启用掩码时返回两字节掩码；未启用时返回零。
         */
        [[nodiscard]] auto NextMask()
            -> std::uint16_t;

        /** @brief 保存的数据层 AEAD 密钥。 */
        std::array<std::uint8_t, 16> Key_;
        /** @brief 用于构造分块 nonce 和长度掩码的种子。 */
        std::array<std::uint8_t, 16> NonceSeed_;
        /** @brief 认证长度模式下递增使用的 nonce。 */
        std::array<std::uint8_t, 12> LegacyNonce_;
        /** @brief 执行分块加密或解密的 AEAD 上下文。 */
        Prism::Crypto::AeadContext Aead_;
        /** @brief 控制长度认证和掩码的协议选项位。 */
        std::uint8_t Options_{static_cast<std::uint8_t>(Option::AuthenticatedLength)};
        /** @brief 非认证长度模式下的数据块 nonce 计数，超过 65535 时停用。 */
        std::uint32_t NonceCount_{0};
        /** @brief 启用分块掩码时使用的 SHAKE 输出流。 */
        std::optional<ShakeXof> MaskStream_;
        /** @brief 是否已写出或读到流结束标记。 */
        bool Finished_{false};
    };

    namespace detail
    {
        /**
         * @brief 根据长度认证模式查询块头大小。
         * @param AuthenticatedLength 是否使用认证长度。
         * @return 长度字段占用的字节数。
         */
        [[nodiscard]] inline auto ChunkLengthBytes(bool AuthenticatedLength) noexcept
            -> std::size_t
        {
            if (AuthenticatedLength)
            {
                return 18;
            }
            return 2;
        }

        /**
         * @brief 检查已解析的块长度是否表示输入结束。
         * @param AuthenticatedLength 是否使用认证长度。
         * @param Length 已解析的长度值。
         * @return 是对应模式的结束标记时返回 true，否则返回 false。
         */
        [[nodiscard]] inline auto IsChunkEnd(bool AuthenticatedLength, std::size_t Length) noexcept
            -> bool
        {
            if (AuthenticatedLength)
            {
                return Length == AuthenticatedLengthEofMarker;
            }
            return Length == 0U;
        }
    } // namespace detail

} // namespace Prism::Vmess
