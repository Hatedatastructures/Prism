/** @file CredPin.cpp @brief 固定账户绑定及其所属凭据材料的实现。 */

#include <Prism/Protocols/Common/Authentication/CredPin.hpp>

#include <utility>

namespace Prism::Protocols
{
    auto CredPin::Pin(
        std::shared_ptr<const Prism::Account::AcctBind> Binding,
        const Prism::Account::CredentialMaterial& Material)
        -> std::expected<CredPin, Prism::Fault::Failure>
    {
        if (!Binding)
            return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        for (const auto& Entry : Binding->Materials()->Credentials())
        {
            if (&Entry == &Material) return CredPin(std::move(Binding), &Material);
        }
        return std::unexpected(
            Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
    }
} // namespace Prism::Protocols
