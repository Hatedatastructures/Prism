/**
 * @file PrepConfig.hpp
 * @brief 配置校验阶段到代次构造阶段的安全密钥交接。
 */
#pragma once

#include <Prism/Application/Configuration/PrismCfg.hpp>
#include <Prism/Application/Configuration/SecretSet.hpp>

#include <memory>
#include <utility>

namespace Prism::Application::Configuration
{

    class CfgParser;
    class GenBuilder;

    namespace Detail
    {
        class SecretResolutionTransaction;
    } // namespace Detail

    /** @brief 在配置校验和代次构造之间持有配置与秘密解析状态。 */
    class PrepConfig final
    {
    public:
        /**
         * @brief 禁止复制配置准备结果。
         * @param 1 被禁止复制的准备结果。
         */
        PrepConfig(const PrepConfig&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的准备结果。
         * @return 此操作已禁用。
         */
        auto operator=(const PrepConfig&)
            -> PrepConfig& = delete;

        /**
         * @brief 移动准备结果。
         * @param 1 被移动的准备结果。
         */
        PrepConfig(PrepConfig&&) noexcept;

        /**
         * @brief 移动赋值准备结果。
         * @param 1 被移动的准备结果。
         * @return 当前对象的引用。
         */
        auto operator=(PrepConfig&&) noexcept
            -> PrepConfig&;

        /** @brief 销毁配置和剩余的秘密解析状态。 */
        ~PrepConfig();

        /**
         * @brief 读取准备好的配置。
         * @return 配置的只读引用，有效期不超过此对象；移动或移出配置会改变其内容。
         */
        [[nodiscard]] auto Configuration() const noexcept
            -> const PrismCfg&;

    private:
        friend class CfgParser;
        friend class GenBuilder;

        /**
         * @brief 接管配置和秘密解析状态。
         * @param Configuration 已准备的配置。
         * @param Resolution 秘密解析状态。
         */
        PrepConfig(PrismCfg Configuration,
                              std::unique_ptr<Detail::SecretResolutionTransaction> Resolution);

        /**
         * @brief 访问秘密解析状态。
         * @return 解析状态引用，须在移出秘密前使用。
         * @note 调用时对象须仍持有解析状态。
         */
        [[nodiscard]] auto Resolution() noexcept
            -> Detail::SecretResolutionTransaction&;

        /**
         * @brief 移出配置。
         * @return 已持有的配置。
         */
        [[nodiscard]] auto TakeConfiguration() &&
            -> PrismCfg;

        /**
         * @brief 封存解析状态并移出已解析的秘密。
         * @return 新持有已解析秘密的存储。
         * @note 成功移出后解析状态被清空，此操作只能调用一次。
         */
        [[nodiscard]] auto TakeResolvedSecrets() &&
            -> std::unique_ptr<SecretSet>;

        /** @brief 准备好的配置。 */
        PrismCfg Configuration_;
        /** @brief 尚未移出的秘密解析状态。 */
        std::unique_ptr<Detail::SecretResolutionTransaction> Resolution_;
    };

    inline auto PrepConfig::Configuration() const noexcept
        -> const PrismCfg&
    {
        return Configuration_;
    }

    inline auto PrepConfig::TakeConfiguration() &&
        -> PrismCfg
    {
        return std::move(Configuration_);
    }

} // namespace Prism::Application::Configuration
