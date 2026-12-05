/** @file RestartPol.hpp @brief 根据真实配置字段差异决定必须重启的字段。 */
#pragma once

#include <Prism/Application/Configuration/PrismCfg.hpp>

#include <string>
#include <vector>

namespace Prism::Application::Reload::RestartPolicy
{
    namespace Configuration = Prism::Application::Configuration;

    /**
     * @brief 按顺序比较影响监听器重启的字段。
     * @param Left 当前监听器配置。
     * @param Right 候选监听器配置。
     * @return 数量与比较字段均相同时返回 true，否则返回 false。
     */
    [[nodiscard]] auto SameListenerShape(const std::vector<Configuration::ListenerEndpoint>& Left,
                                         const std::vector<Configuration::ListenerEndpoint>& Right) noexcept
        -> bool;

    /**
     * @brief 按标识对照 QUIC 协议的名称、类型与数量。
     * @param Left 当前配置。
     * @param Right 候选配置。
     * @return 比较项匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto SameQuicEngineKinds(const Configuration::PrismCfg& Left,
                                           const Configuration::PrismCfg& Right) noexcept
        -> bool;

    /**
     * @brief 借用当前配置和候选配置用于差异比较。
     * @details 两份配置在引用使用期间保持有效。
     */
    struct Input final
    {
        /** @brief 已生效的配置。 */
        const Configuration::PrismCfg& Current;
        /** @brief 待比较的候选配置。 */
        const Configuration::PrismCfg& Candidate;
    };

    /**
     * @brief 比较配置并列出需要重启的字段。
     * @param Request 同步借用的当前配置和候选配置。
     * @return 需要重启的字段路径；比较项无需重启时返回空列表。
     * @details 结果只包含字段路径，不包含字段值。
     */
    [[nodiscard]] auto RestartRequiredFields(const Input Request)
        -> std::vector<std::string>;
} // namespace Prism::Application::Reload::RestartPolicy
