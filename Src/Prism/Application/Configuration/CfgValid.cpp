/** @file CfgValid.cpp @brief 调度内部校验流水线并返回 typed 结果。 */

#include <Prism/Application/Configuration/CfgValid.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Capability.hpp>
#include <Prism/Application/Configuration/Validation/Detail/RefValOwn.hpp>

namespace Prism::Application::Configuration
{

    auto CfgValid::Validate(const PrismCfg& Configuration)
        -> Result
    {
        return Validate(ValidationRequest{
            Configuration, ValidationOptions{.CheckSecrets = true, .CheckCapabilities = true}});
    }

    auto CfgValid::Validate(ValidationRequest Request)
        -> Result
    {
        return Validation::ValidateConfiguration(Request);
    }

    auto CfgValid::CapabilityFromName(const std::string_view Name)
        -> std::optional<Prism::Composition::Builtin::Capability>
    {
        return Validation::CapabilityFromName(Name);
    }

} // namespace Prism::Application::Configuration
