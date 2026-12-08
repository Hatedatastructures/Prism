/** @file Valid.cpp @brief 调度内部校验流水线并返回 typed 结果。 */

#include <Prism/Application/Configuration/Check/Valid.hpp>
#include <Prism/Application/Configuration/Validation/Orchestrator.hpp>
#include <Prism/Application/Configuration/ValidationCheck/Capability.hpp>

namespace Prism::Application::Configuration
{

    auto ConfigValidator::Validate(const PrismConfig& Configuration)
        -> Result
    {
        return Validate(ValidationRequest{Configuration,
            ValidationOptions{.CheckSecrets = true, .CheckCapabilities = true}});
    }

    auto ConfigValidator::Validate(ValidationRequest Request)
        -> Result
    {
        return Validation::ValidateConfiguration(Request);
    }

    auto ConfigValidator::CapabilityFromName(const std::string_view Name)
        -> std::optional<Prism::Composition::Builtin::Capability>
    {
        return Validation::CapabilityFromName(Name);
    }

} // namespace Prism::Application::Configuration
