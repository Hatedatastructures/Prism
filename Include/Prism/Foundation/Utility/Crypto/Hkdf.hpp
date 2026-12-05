/**
 * @file Hkdf.hpp
 * @brief SHA、HMAC 与 TLS 1.3 HKDF 的同步值结果接口。
 * @details 输入借用到同步调用返回。
 */
#pragma once

#include <Prism/Foundation/Utility/Crypto/Operation.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>

namespace Prism::Crypto
{
    /** @brief SHA-256 固定摘要字节数。 */
    constexpr std::size_t Sha256Len = 32;
    /** @brief SHA-512 固定摘要字节数。 */
    constexpr std::size_t Sha512Len = 64;

    /**
     * @brief 计算 HMAC-SHA256；输入同步借用，成功值拥有 32 字节摘要。
     * @param Key 调用期间借用的密钥。
     * @param Data 调用期间借用的数据。
     * @return 成功返回 32 字节摘要；原生运算失败时返回 Failure，不提供伪造摘要。
     */
    [[nodiscard]] auto HmacSha256(std::span<const std::uint8_t> Key, std::span<const std::uint8_t> Data)
        -> std::expected<std::array<std::uint8_t, Sha256Len>, Fault::Failure>;

    /**
     * @brief 计算 HMAC-SHA512。
     * @param Key 调用期间借用的密钥。
     * @param Data 调用期间借用的数据。
     * @return 成功返回 64 字节摘要，原生运算失败时返回 Failure。
     */
    [[nodiscard]] auto HmacSha512(std::span<const std::uint8_t> Key, std::span<const std::uint8_t> Data)
        -> std::expected<std::array<std::uint8_t, Sha512Len>, Fault::Failure>;

    /**
     * @brief 提取 HKDF-SHA256 伪随机密钥；空盐按 RFC 5869 使用 32 字节零盐。
     * @param Salt 调用期间借用的盐，可为空。
     * @param IKM 调用期间借用的输入密钥材料。
     * @return 成功值拥有 PRK；任何 HMAC 失败直接向上返回，不继续派生。
     */
    [[nodiscard]] auto HkdfExtract(const std::span<const std::uint8_t> Salt,
                                   const std::span<const std::uint8_t> IKM)
        -> std::expected<std::array<std::uint8_t, Sha256Len>, Fault::Failure>;

    /** @brief 一次 HKDF 扩展所借用的完整 PRK 和域分离信息。 */
    struct HkdfExpandInput final
    {
        /** @brief 至少 32 字节，完整参与 HMAC 的伪随机密钥。 */
        std::span<const std::uint8_t> Prk;
        /** @brief 不隐式截断的上下文原始字节。 */
        std::span<const std::uint8_t> Info;
    };

    /**
     * @brief 将 HKDF-SHA256 派生结果写入调用者缓冲区。
     * @param Input 借用的 PRK 和上下文；PRK 至少 32 字节，上下文至多 514 字节。
     * @param Output 接收结果的缓冲，至多 8160 字节，且不得与输入重叠。
     * @return 成功返回 Success；参数无效或底层派生失败时返回 Failure。
     * @details 参数拒绝不写输出，底层失败擦除输出。
     */
    [[nodiscard]] auto HkdfExpand(HkdfExpandInput Input, std::span<std::uint8_t> Output)
        -> Fault::Failure;

    /** @brief TLS 1.3 扩展标签的领域输入；输出长度以目标 span 为唯一事实。 */
    struct ExpandParams final
    {
        /** @brief 借用的输入密钥。 */
        std::span<const std::uint8_t> Secret;
        /** @brief 不含 tls13 前缀的标签。 */
        std::string_view Label;
        /** @brief 借用的上下文摘要。 */
        std::span<const std::uint8_t> Context;
    };

    /**
     * @brief 编码 TLS 1.3 标签并派生到调用者缓冲区。
     * @param Params 调用期间借用的密钥、标签和上下文；标签最多 249 字节，上下文最多 255 字节。
     * @param Output 接收结果的缓冲，最多 8160 字节，且不得与输入重叠。
     * @return 成功返回 Success；参数无效或底层派生失败时返回 Failure。
     * @note 密钥至少 32 字节；参数拒绝不写输出，底层失败擦除输出。
     */
    [[nodiscard]] auto ExpandLabel(ExpandParams Params, std::span<std::uint8_t> Output)
        -> Fault::Failure;

    /** @brief 顺序参与一个 SHA-256 摘要的分段输入；描述表及各段均同步借用。 */
    struct HashInput final
    {
        /**
         * @brief 借用分段描述表。
         * @param Input 描述表及其字节段须在计算期间保持有效。
         */
        explicit HashInput(const std::span<const std::span<const std::uint8_t>> Input) noexcept
            : Segments(Input)
        {
        }

        /** @brief 按摘要顺序排列的借用字节段。 */
        std::span<const std::span<const std::uint8_t>> Segments;
    };

    /**
     * @brief 顺序计算多段 SHA-256，无拼接、无动态分配，成功值拥有摘要。
     * @param Input 调用期间借用的分段描述表及各字节段。
     * @return 成功返回摘要；任一初始化、更新或收尾失败返回 Failure。
     * @note 本同步计算没有取消、关闭或 executor。
     */
    [[nodiscard]] auto Sha256(HashInput Input)
        -> std::expected<std::array<std::uint8_t, Sha256Len>, Fault::Failure>;

    /**
     * @brief 计算单段 SHA-256。
     * @param Data 调用期间借用的数据。
     * @return 成功返回摘要；摘要计算失败时返回 Failure。
     */
    [[nodiscard]] inline auto Sha256(const std::span<const std::uint8_t> Data)
        -> std::expected<std::array<std::uint8_t, Sha256Len>, Fault::Failure>
    {
        const std::array<std::span<const std::uint8_t>, 1> Segments{Data};
        return Sha256(HashInput{Segments});
    }
} // namespace Prism::Crypto
