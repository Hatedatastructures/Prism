/**
 * @file ReloadControl.hpp
 * @brief 只准备并验证配置代次；运行时确认和发布由 Application 负责。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Error.hpp>
#include <Prism/Application/Configuration/Model/GenerationBuilder.hpp>

#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Application::Configuration
{

    /** @brief 准备重载候选配置所需的输入。 */
    struct ReloadRequest final
    {
        /** @brief 调用方认为当前生效的配置代次。 */
        Prism::GenerationId BaseGeneration{};
        /** @brief 按值接管的候选配置。 */
        PrismConfig Configuration{};
        /** @brief 校验候选配置使用的内建组件快照。 */
        std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins{};
        /** @brief 解析候选配置秘密引用的回调。 */
        std::function<std::optional<std::string>(std::string_view)> SecretResolver{};
        /** @brief 除内建快照外可用的能力。 */
        Prism::Composition::Builtin::CapabilitySet AvailableCapabilities{};
    };

    /** @brief 校验当前代次并准备重载候选。 */
    class ReloadController final
    {
    public:
        /** @brief 候选配置代次或准备错误。 */
        using Result = std::expected<SharedConfigurationGeneration, ConfigError>;

        /**
         * @brief 校验当前代次并构造下一个配置代次。
         * @param Current 同步准备期间借用的当前配置代次。
         * @param Request 按值接管的候选配置及准备依赖。
         * @return 成功返回候选代次；代次无效或不匹配返回 PublishConflict，禁用重载返回 HotReloadDisabled，
         *         代次耗尽返回 InvalidGeneration，其他准备失败返回构建错误。
         * @details 此操作不执行运行时确认或发布。
         */
        [[nodiscard]] auto Prepare(const SharedConfigurationGeneration& Current, ReloadRequest Request) const
            -> Result;
    };

} // namespace Prism::Application::Configuration
