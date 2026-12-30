/**
 * @file CredentialPin.cpp
 * @brief 固定账户绑定及其所属凭据材料的实现。
 */

#include <Prism/Protocols/Common/Provider/CredentialPin.hpp>

#include <utility>

namespace Prism::Protocols
{
    auto CredentialPin::Pin(std::shared_ptr<const Prism::Account::AccountBinding> Binding,
        const Prism::Account::CredentialMaterial& Material)
        -> std::expected<CredentialPin, Prism::Fault::Failure>
    {
        if (!Binding)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        for (const auto& Entry : Binding->Materials()->Credentials())
        {
            if (&Entry == &Material)
                return CredentialPin(std::move(Binding), &Material);
        }
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
    }
} // namespace Prism::Protocols
