/** @file Boot.cpp @brief Bootstrap JSON 与禁止缓存响应实现。 */
#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Application/Admin/Routes/Json/Boot.hpp>
#include <Prism/Application/Admin/Routes/Json/Http.hpp>
#include <Prism/Infra/Text/Hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Operations::HttpDetail
{
    namespace
    {
        [[nodiscard]] auto SerializeIdentityDocument(const BootstrapIdentity& Identity,
            const bool IncludeCommandToken)
            -> std::optional<std::string>
        {
            const auto Incarnation = Prism::Text::EncodeHexLowerArray(Identity.ProcessIncarnation());
            JsonWriter Writer(1024U);
            if (!Writer.Append("{") || !Writer.Key("api_version") || !Writer.String("2") ||
                !Writer.Append(",") || !Writer.Key("instance_key") ||
                !Writer.String(Identity.InstanceKey()) || !Writer.Append(",") ||
                !Writer.Key("process_id") || !Writer.Decimal(Identity.Process().Value()) ||
                !Writer.Append(",") || !Writer.Key("process_incarnation") ||
                !Writer.String(std::string_view(Incarnation.data(), Incarnation.size())))
            {
                return std::nullopt;
            }
            if (IncludeCommandToken)
            {
                const auto Token = Prism::Text::EncodeHexLowerArray(Identity.Token());
                if (!Writer.Append(",") || !Writer.Key("command_token") ||
                    !Writer.String(std::string_view(Token.data(), Token.size())))
                {
                    return std::nullopt;
                }
            }
            if (!Writer.Append(",") || !Writer.Key("capabilities") || !Writer.Append("["))
            {
                return std::nullopt;
            }
            bool FirstCapability = true;
            for (const auto Capability : BootstrapCapabilities)
            {
                const bool MissingSamples = !Identity.HasHistory() && Capability.starts_with("history.");
                const bool WriteOnly = Capability.ends_with(".drain") || Capability.ends_with(".cancel") ||
                    Capability.ends_with(".reset") || Capability.ends_with(".revoke") ||
                    Capability.ends_with(".adjust") || Capability.starts_with("configuration.reload.");
                if (MissingSamples || (!IncludeCommandToken && WriteOnly))
                {
                    continue;
                }
                if ((!FirstCapability && !Writer.Append(",")) || !Writer.String(Capability))
                {
                    return std::nullopt;
                }
                FirstCapability = false;
            }
            if (!Writer.Append("]") || !Writer.Append("}") || !Writer.Good())
            {
                return std::nullopt;
            }
            return std::move(Writer).Take();
        }
    } // namespace

    [[nodiscard]] auto SerializeBootstrap(const BootstrapIdentity& Identity)
        -> std::optional<std::string>
    {
        return SerializeIdentityDocument(Identity, true);
    }

    [[nodiscard]] auto SerializeMetadata(const BootstrapIdentity& Identity)
        -> std::optional<std::string>
    {
        return SerializeIdentityDocument(Identity, false);
    }

    [[nodiscard]] auto MakeNoStoreResponse(const int Status, std::string Body)
        -> std::string
    {
        auto Result = MakeResponse(Status, std::move(Body));
        const auto HeaderEnd = Result.find("\r\n\r\n");
        if (HeaderEnd != std::string::npos)
        {
            Result.insert(HeaderEnd + 2U, "Cache-Control: no-store\r\n");
        }
        return Result;
    }

} // namespace Prism::Operations::HttpDetail
