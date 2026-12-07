/** @file UuidPicker.cpp @brief UUID 凭据材料投影实现。 */

#include <Prism/Protocols/Common/Provider/UuidPicker.hpp>

namespace Prism::Protocols::Common
{
    UuidPicker::UuidPicker(std::optional<std::array<std::uint8_t, 16>>& Result) : Result_(Result)
    {
    }

    auto UuidPicker::operator()(const std::shared_ptr<const Prism::Account::AccountBinding>&,
        const Prism::Account::CredentialMaterial& Material) const
        -> void
    {
        if (Result_)
            return;
        const auto Credential = Material.Credential.View();
        if (Credential.Size() != std::array<std::uint8_t, 16>{}.size())
            return;
        auto& Uuid = Result_.emplace();
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = std::to_integer<std::uint8_t>(Credential.Bytes()[Index]);
        }
    }

    [[nodiscard]] auto FirstUuidCredential(const Prism::Account::CredentialIndexView& Credentials)
        -> std::optional<std::array<std::uint8_t, 16>>
    {
        std::optional<std::array<std::uint8_t, 16>> Result;
        const auto Enumerated =
            Credentials.ForEachCredential(Prism::Account::CredentialKind::Uuid, UuidPicker{Result});
        if (!Enumerated)
            return std::nullopt;
        return Result;
    }
} // namespace Prism::Protocols::Common
