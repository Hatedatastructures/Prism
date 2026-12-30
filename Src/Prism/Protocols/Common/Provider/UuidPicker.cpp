/**
 * @file UuidPicker.cpp
 * @brief UUID 凭据材料投影实现。
 */

#include <Prism/Protocols/Common/Provider/UuidPicker.hpp>
#include <Prism/Infra/Text/Hex.hpp>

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

    auto ParseUuid(std::string_view Text) noexcept
        -> std::optional<std::array<std::uint8_t, 16>>
    {
        if (Text.size() != 36U)
        {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16> Value{};
        std::size_t Offset = 0;
        for (std::size_t Index = 0; Index < Text.size();)
        {
            if (Index == 8U || Index == 13U || Index == 18U || Index == 23U)
            {
                if (Text[Index++] != '-')
                {
                    return std::nullopt;
                }
                continue;
            }
            const int High = Prism::Text::HexNibble(Text[Index++]);
            const int Low = Prism::Text::HexNibble(Text[Index++]);
            if (High < 0 || Low < 0 || Offset >= Value.size())
            {
                return std::nullopt;
            }
            Value[Offset++] = static_cast<std::uint8_t>((High << 4) | Low);
        }
        if (Offset != Value.size())
        {
            return std::nullopt;
        }
        return Value;
    }
} // namespace Prism::Protocols::Common
