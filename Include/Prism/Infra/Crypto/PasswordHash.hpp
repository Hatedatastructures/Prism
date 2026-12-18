/**
 * @file PasswordHash.hpp
 * @brief 基于 BoringSSL scrypt 的管理员密码哈希、解析与恒定时间校验接口。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Crypto
{

    /** @brief 管理员密码允许的最短字节数。 */
    inline constexpr std::size_t MinAdminPasswordBytes = 12U;
    /** @brief 管理员密码允许的最长字节数。 */
    inline constexpr std::size_t MaxAdminPasswordBytes = 1024U;
    /** @brief 默认 scrypt 迭代参数 N（2^15）。 */
    inline constexpr std::uint64_t DefaultScryptN = 32768ULL;
    /** @brief 允许的最小 scrypt 迭代参数 N（2^14）。 */
    inline constexpr std::uint64_t MinScryptN = 16384ULL;
    /** @brief 允许的最大 scrypt 迭代参数 N（2^20）。 */
    inline constexpr std::uint64_t MaxScryptN = 1048576ULL;
    /** @brief 默认 scrypt 块大小参数 r。 */
    inline constexpr std::uint64_t DefaultScryptR = 8ULL;
    /** @brief 允许的最小 scrypt 块大小参数 r。 */
    inline constexpr std::uint64_t MinScryptR = 8ULL;
    /** @brief 允许的最大 scrypt 块大小参数 r。 */
    inline constexpr std::uint64_t MaxScryptR = 32ULL;
    /** @brief 默认 scrypt 并行度参数 p。 */
    inline constexpr std::uint64_t DefaultScryptP = 1ULL;
    /** @brief 允许的最小 scrypt 并行度参数 p。 */
    inline constexpr std::uint64_t MinScryptP = 1ULL;
    /** @brief 允许的最大 scrypt 并行度参数 p。 */
    inline constexpr std::uint64_t MaxScryptP = 8ULL;
    /** @brief 单次 scrypt 派生允许的最大内存预算（128 MiB）。 */
    inline constexpr std::size_t MaxScryptMemoryBytes = 128U * 1024U * 1024U;
    /** @brief 允许的最短盐值字节数。 */
    inline constexpr std::size_t MinScryptSaltBytes = 16U;
    /** @brief 允许的最长盐值字节数。 */
    inline constexpr std::size_t MaxScryptSaltBytes = 64U;
    /** @brief 默认生成的盐值字节数。 */
    inline constexpr std::size_t DefaultScryptSaltBytes = 16U;
    /** @brief 派生的密钥校验摘要字节数。 */
    inline constexpr std::size_t ScryptKeyBytes = 32U;

    /** @brief RFC 7914 scrypt 工作因子参数。 */
    struct ScryptParams final
    {
        /** @brief 成本因子 N，必须为 2 的幂。 */
        std::uint64_t Cost{DefaultScryptN};
        /** @brief 块大小因子 r。 */
        std::uint64_t BlockSize{DefaultScryptR};
        /** @brief 并行度因子 p。 */
        std::uint64_t Parallelism{DefaultScryptP};
    };

    /**
     * @brief 保存已验证 scrypt 参数、盐值与派生密钥的只读校验器。
     * @details 销毁时擦除密钥与盐值内存。
     */
    class PasswordVerifier final
    {
    public:
        /** @brief 构造未初始化的空校验器。 */
        PasswordVerifier() noexcept = default;

        /**
         * @brief 构造包含指定参数、盐值和摘要的校验器。
         * @param Params 合法的 scrypt 工作因子。
         * @param Salt 原始盐值字节，长度须在允许范围内。
         * @param DerivedKey 32 字节派生密钥摘要。
         */
        PasswordVerifier(ScryptParams Params, std::span<const std::uint8_t> Salt,
            const std::array<std::uint8_t, ScryptKeyBytes>& DerivedKey) noexcept;

        /** @brief 擦除内存中的盐值和摘要并销毁对象。 */
        ~PasswordVerifier() noexcept;

        /**
         * @brief 复制校验器。
         * @param Other 复制来源校验器。
         */
        PasswordVerifier(const PasswordVerifier& Other) noexcept = default;

        /**
         * @brief 复制赋值校验器。
         * @param Other 复制来源校验器。
         * @return 当前对象引用。
         */
        auto operator=(const PasswordVerifier& Other) noexcept -> PasswordVerifier& = default;

        /**
         * @brief 移动校验器并擦除源对象敏感字节。
         * @param Other 移出后将清零的来源校验器。
         */
        PasswordVerifier(PasswordVerifier&& Other) noexcept;

        /**
         * @brief 移动赋值校验器并擦除源对象敏感字节。
         * @param Other 移出后将清零的来源校验器。
         * @return 当前对象引用。
         */
        auto operator=(PasswordVerifier&& Other) noexcept -> PasswordVerifier&;

        /**
         * @brief 查询校验器是否持有有效的已解析哈希材料。
         * @return 有效时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Valid() const noexcept
            -> bool;

        /**
         * @brief 读取校验器使用的 scrypt 参数。
         * @return scrypt 参数副本。
         */
        [[nodiscard]] auto Params() const noexcept
            -> ScryptParams;

        /**
         * @brief 读取只读盐值视图。
         * @return 盐值字节视图，有效期不超过本对象。
         */
        [[nodiscard]] auto Salt() const noexcept
            -> std::span<const std::uint8_t>;

        /**
         * @brief 读取只读派生摘要视图。
         * @return 32 字节摘要视图，有效期不超过本对象。
         */
        [[nodiscard]] auto Key() const noexcept
            -> std::span<const std::uint8_t>;

        /**
         * @brief 编码为规范的 `scrypt$N$r$p$salt_hex$hash_hex` 文本。
         * @return 校验器有效时返回规范文本，无效时返回空字符串。
         */
        [[nodiscard]] auto Encode() const
            -> std::string;

    private:
        /** @brief 使用 OPENSSL_cleanse 擦除敏感字段。 */
        auto Cleanse() noexcept
            -> void;

        /** @brief scrypt 工作因子。 */
        ScryptParams Params_{};
        /** @brief 盐值定长缓冲区。 */
        std::array<std::uint8_t, MaxScryptSaltBytes> Salt_{};
        /** @brief 实际盐值字节数。 */
        std::size_t SaltSize_{0U};
        /** @brief 32 字节派生摘要。 */
        std::array<std::uint8_t, ScryptKeyBytes> Key_{};
        /** @brief 是否包含完整有效材料。 */
        bool Valid_{false};
    };

    /**
     * @brief 检查管理员密码是否过短、超长、含控制字符或属于弱口令。
     * @param Password 同步借用的密码文本。
     * @return 属于弱密码或格式不合法时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsWeakAdminPassword(std::string_view Password) noexcept
        -> bool;

    /**
     * @brief 校验 scrypt 参数是否满足安全下界和内存上界。
     * @param Params 待校验的 scrypt 参数。
     * @return 参数安全且未超过内存预算时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsValidScryptParams(ScryptParams Params) noexcept
        -> bool;

    /**
     * @brief 解析规范格式的 `scrypt$N$r$p$salt_hex$hash_hex` 密码哈希。
     * @param Encoded 同步借用的哈希文本。
     * @return 成功返回校验器；格式、参数或长度无效时返回失败。
     */
    [[nodiscard]] auto ParsePasswordHash(std::string_view Encoded)
        -> std::expected<PasswordVerifier, Prism::Fault::Failure>;

    /**
     * @brief 为合法管理员密码生成带随机盐值的内存校验器。
     * @param Password 同步借用的管理员密码，须通过强度检查。
     * @param Params 使用的 scrypt 工作因子，默认 N=32768, r=8, p=1。
     * @return 成功返回校验器；弱密码、参数非法或底层密码学失败时返回错误。
     */
    [[nodiscard]] auto MakePasswordVerifier(std::string_view Password, ScryptParams Params = {})
        -> std::expected<PasswordVerifier, Prism::Fault::Failure>;

    /**
     * @brief 为合法管理员密码生成规范文本格式的 scrypt 哈希。
     * @param Password 同步借用的管理员密码，须通过强度检查。
     * @param Params 使用的 scrypt 工作因子，默认 N=32768, r=8, p=1。
     * @return 成功返回规范哈希文本；失败时返回错误。
     */
    [[nodiscard]] auto HashPassword(std::string_view Password, ScryptParams Params = {})
        -> std::expected<std::string, Prism::Fault::Failure>;

    /**
     * @brief 使用恒定时间比较校验候选密码是否匹配目标校验器。
     * @param Verifier 同步借用的只读密码校验器。
     * @param Candidate 同步借用的候选密码文本。
     * @return 候选密码匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto VerifyPassword(const PasswordVerifier& Verifier, std::string_view Candidate) noexcept
        -> bool;

} // namespace Prism::Crypto
