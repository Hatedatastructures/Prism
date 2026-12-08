/**
 * @file GenerationBuilder.hpp
 * @brief Prism 配置 generation 构造器接口。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Valid.hpp>
#include <Prism/Application/Configuration/Model/Generation.hpp>
#include <Prism/Application/Configuration/Prepare.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration
{

    /** @brief 从原始配置构造配置代次的输入。 */
    struct GenerationBuildOptions final
    {
        /** @brief 待校验的配置及其内联秘密。 */
        PrismConfig Configuration{};
        /** @brief 用于校验和保存的内建组件快照。 */
        std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins{};
        /** @brief 内联秘密未命中时使用的外部解析回调。 */
        std::function<std::optional<std::string>(std::string_view)> SecretResolver{};
        /** @brief 除内建快照外可用的能力。 */
        Prism::Composition::Builtin::CapabilitySet AvailableCapabilities{};
        /** @brief 代次标识；零值会被替换为 1。 */
        Prism::GenerationId Generation{};
    };

    /** @brief 原始配置代次构造请求。 */
    using GenerationBuildRequest = GenerationBuildOptions;

    /** @brief 从已准备配置构造配置代次的输入。 */
    struct PreparedGenerationBuildRequest final
    {
        /** @brief 持有配置及已解析秘密的准备结果。 */
        PrepConfig Prepared;
        /** @brief 用于校验和保存的内建组件快照。 */
        std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins{};
        /** @brief 除内建快照外可用的能力。 */
        Prism::Composition::Builtin::CapabilitySet AvailableCapabilities{};
        /** @brief 代次标识；零值会被替换为 1。 */
        Prism::GenerationId Generation{};
    };

    /** @brief 校验配置并构造不可变配置代次。 */
    class GenBuilder final
    {
    public:
        /** @brief 配置代次构造结果或配置错误。 */
        using Result = std::expected<SharedConfigurationGeneration, ConfigError>;
        /** @brief 根据引用名借出已解析秘密的回调。 */
        using SecretLookup = std::function<SecretSet::View(std::string_view)>;

        /**
         * @brief 解析秘密并构造配置代次。
         * @param Options 按值接管的配置、解析器和可用能力。
         * @return 成功返回配置代次，校验失败时返回配置错误。
         * @note 外部秘密解析回调异常按未解析处理；内存分配异常可能传播。
         */
        [[nodiscard]] static auto Build(GenerationBuildOptions Options)
            -> Result;

        /**
         * @brief 使用已准备配置构造配置代次。
         * @param Request 按值接管的准备结果和可用能力。
         * @return 成功返回配置代次，校验失败时返回配置错误。
         * @details 校验只查找此前已解析的秘密。
         * @note 内存分配异常可能传播。
         */
        [[nodiscard]] static auto Build(PreparedGenerationBuildRequest Request)
            -> Result;

    private:
        /**
         * @brief 使用指定秘密查找方式校验准备结果。
         * @param Request 同步借用的配置和能力输入。
         * @param Lookup 按值接收、校验期间调用的秘密查找回调。
         * @return 校验通过时为空结果，否则返回配置错误。
         */
        [[nodiscard]] static auto ValidatePrepared(PreparedGenerationBuildRequest& Request,
            SecretLookup Lookup)
            -> ConfigValidator::Result;

        /**
         * @brief 将已校验的准备结果移入配置代次。
         * @param Request 已校验的配置和能力输入。
         * @return 新构造的配置代次。
         */
        [[nodiscard]] static auto BuildValidated(PreparedGenerationBuildRequest Request)
            -> Result;
    };

} // namespace Prism::Application::Configuration
