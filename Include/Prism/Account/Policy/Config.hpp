/** @file Config.hpp
 * @brief 账户和用户组共用的逐项继承配置与唯一有效策略编译。
 */
#pragma once
#include <Prism/Account/Failure.hpp>

#include <cstdint>
#include <expected>
#include <optional>

namespace Prism::Account
{
    /** @brief 账户并发连接、子流和可归还字节预约的限制。 */
    struct QuotaConfig final
    {
        /** @brief 并发连接数上限；空值不施加配置上限，零表示不准入。 */
        std::optional<std::uint32_t> MaxConnections;
        /** @brief 并发子流数上限；空值不施加配置上限，零表示不准入。 */
        std::optional<std::uint32_t> MaxStreams;
        /** @brief 可归还的字节预约上限；零不施加配置上限。 */
        std::uint64_t MaxBytes{0U};
    };

    /** @brief 限额的继承和限制方式。 */
    enum class LimitMode : std::uint8_t
    {
        /** @brief 使用组配置。 */
        Inherit,
        /** @brief 显式不限制。 */
        Unlimited,
        /** @brief 使用指定数值，零也是有效限制。 */
        Finite,
    };

    /** @brief 账户流量结算的自然周期。 */
    enum class CycleKind : std::uint8_t
    {
        /** @brief 按日结算。 */
        Day,
        /** @brief 按周结算。 */
        Week,
        /** @brief 按月结算。 */
        Month,
        /** @brief 不按自然周期重置。 */
        None,
    };

    /** @brief 单个限额的配置方式及数值。 */
    struct LimitConfiguration final
    {
        /** @brief 选择继承、不限或有限额。 */
        LimitMode Mode{LimitMode::Inherit};
        /** @brief 有限额模式使用的数值；其他模式须为零。 */
        std::uint64_t Value{0};
    };

    /** @brief 自然结算周期和相对 UTC 的固定偏移。 */
    struct CycleConfiguration final
    {
        /** @brief 周期类型，默认按月。 */
        CycleKind Kind{CycleKind::Month};
        /** @brief 相对 UTC 的分钟数，默认 UTC+08:00。 */
        std::int32_t OffsetMinutes{480};
        /**
         * @brief 比较两个周期配置。
         * @param 1 第一个配置。
         * @param 2 第二个配置。
         * @return 周期和偏移均相同时返回 true，否则返回 false。
         */
        friend auto operator==(const CycleConfiguration&, const CycleConfiguration&) -> bool = default;
    };

    /** @brief 每项只有一个正式配置；周期未指定继承组，否则采用自然月 UTC+08:00。 */
    struct PolicyConfig final
    {
        /** @brief 并发连接数限制。 */
        LimitConfiguration Connections;
        /** @brief 并发子流数限制。 */
        LimitConfiguration Streams;
        /** @brief 结算周期内的流量字节数限制。 */
        LimitConfiguration TrafficBytes;
        /** @brief 每秒上传字节数限制。 */
        LimitConfiguration UploadBytesPerSecond;
        /** @brief 每秒下载字节数限制。 */
        LimitConfiguration DownloadBytesPerSecond;
        /** @brief 每秒准入次数限制。 */
        LimitConfiguration AdmissionsPerSecond;
        /** @brief 结算周期；空值继承组配置。 */
        std::optional<CycleConfiguration> Cycle;
    };

    /** @brief 已解析的生效策略；nullopt 表示不限，不用零值承担第二种意义。 */
    struct EffectivePolicy final
    {
        /** @brief 已解析的并发连接上限。 */
        std::optional<std::uint32_t> Connections;
        /** @brief 已解析的并发子流上限。 */
        std::optional<std::uint32_t> Streams;
        /** @brief 已解析的周期流量字节上限。 */
        std::optional<std::uint64_t> TrafficBytes;
        /** @brief 已解析的每秒上传字节上限。 */
        std::optional<std::uint64_t> UploadBytesPerSecond;
        /** @brief 已解析的每秒下载字节上限。 */
        std::optional<std::uint64_t> DownloadBytesPerSecond;
        /** @brief 已解析的每秒准入次数上限。 */
        std::optional<std::uint64_t> AdmissionsPerSecond;
        /** @brief 已解析的结算周期。 */
        CycleConfiguration Cycle;
    };

    /** @brief 数据面流量与带宽策略；并发仍仅由 QuotaConfig 持有，准入仅由 RatePolicy 持有。 */
    struct TransferPolicy final
    {
        /** @brief 周期流量字节上限；空值表示不限。 */
        std::optional<std::uint64_t> TrafficBytes;
        /** @brief 每秒上传字节上限；空值表示不限。 */
        std::optional<std::uint64_t> UploadBytesPerSecond;
        /** @brief 每秒下载字节上限；空值表示不限。 */
        std::optional<std::uint64_t> DownloadBytesPerSecond;
        /** @brief 流量结算周期。 */
        CycleConfiguration Cycle;
    };

    /**
     * @brief 解析账户限额及其组配置。
     * @param Account 账户限额；继承模式时使用 Group。
     * @param Group 账户选择继承时使用的组限额。
     * @return 选中有限额模式时返回数值，其他模式返回空值。
     */
    [[nodiscard]] auto ResolveLimit(const LimitConfiguration& Account,
        const LimitConfiguration& Group) noexcept
        -> std::optional<std::uint64_t>;

    /**
     * @brief 校验一份账户或组策略配置。
     * @param Value 要校验的配置。
     * @return 字段有效时成功，模式、数值或周期无效时返回 InvalidArgument。
     */
    [[nodiscard]] auto ValidatePolicyCfg(const PolicyConfig& Value) noexcept
        -> std::expected<void, Fault::Failure>;

    /**
     * @brief 校验并编译账户和组的有效策略。
     * @param Account 账户配置，逐项覆盖或继承组配置。
     * @param Group 继承时使用的组配置。
     * @return 成功返回已解析策略；任一配置无效时返回错误。
     */
    [[nodiscard]] auto CompilePolicy(const PolicyConfig& Account, const PolicyConfig& Group = {})
        -> std::expected<EffectivePolicy, Fault::Failure>;
} // namespace Prism::Account
