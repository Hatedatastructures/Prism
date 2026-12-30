/**
 * @file Boot.cpp
 * @brief 管理员登录、会话状态与元数据 JSON 序列化实现。
 */
#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Application/Admin/Routes/Json/Boot.hpp>
#include <Prism/Infra/Text/Hex.hpp>

#include <glaze/glaze.hpp>
#include <openssl/mem.h>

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
        /** @brief 严格匹配登录请求体的 JSON 映射结构。 */
        struct LoginPayload final
        {
            /** @brief 管理员密码字段。 */
            std::string password;
        };

        /** @brief 严格 Glaze 选项：拒绝未知字段和缺失字段。 */
        inline constexpr auto StrictLoginOptions = []
        {
            glz::opts Result;
            Result.error_on_unknown_keys = true;
            Result.error_on_missing_keys = true;
            return Result;
        }();

        /** @brief 追加实例公共身份与可用能力数组，调用方负责闭合外层对象。 */
        [[nodiscard]] auto AppendIdentityAndCapabilities(JsonWriter& Writer,
            const BootstrapIdentity& Identity)
            -> bool
        {
            const auto Incarnation = Prism::Text::EncodeHexLowerArray(Identity.ProcessIncarnation());
            const bool HeadOk = Writer.Key("api_version") && Writer.String("2") && Writer.Append(",") &&
                Writer.Key("instance_key") && Writer.String(Identity.InstanceKey()) && Writer.Append(",") &&
                Writer.Key("process_id") && Writer.Decimal(Identity.Process().Value()) && Writer.Append(",") &&
                Writer.Key("process_incarnation") &&
                Writer.String(std::string_view(Incarnation.data(), Incarnation.size())) &&
                Writer.Append(",") && Writer.Key("capabilities") && Writer.Append("[");
            if (!HeadOk)
            {
                return false;
            }
            bool First = true;
            for (const auto Capability : BootstrapCapabilities)
            {
                const bool MissingSamples = !Identity.HasHistory() && Capability.starts_with("history.");
                if (MissingSamples)
                {
                    continue;
                }
                if (!First && !Writer.Append(","))
                {
                    return false;
                }
                if (!Writer.String(Capability))
                {
                    return false;
                }
                First = false;
            }
            return Writer.Append("]");
        }
    } // namespace

    [[nodiscard]] auto ParseLoginPassword(const std::string_view Body)
        -> std::optional<std::string>
    {
        if (Body.empty())
        {
            return std::nullopt;
        }
        LoginPayload Parsed;
        if (glz::read<StrictLoginOptions>(Parsed, Body))
        {
            if (!Parsed.password.empty())
            {
                OPENSSL_cleanse(Parsed.password.data(), Parsed.password.size());
                Parsed.password.clear();
            }
            return std::nullopt;
        }
        if (Parsed.password.empty())
        {
            return std::nullopt;
        }
        return std::move(Parsed.password);
    }

    [[nodiscard]] auto SerializeLoginResponse(const BootstrapIdentity& Identity, const LoginOutcome& Outcome)
        -> std::optional<std::string>
    {
        JsonWriter Writer(2048U);
        const bool PrefixOk = Writer.Append("{") && Writer.Key("session_id") &&
            Writer.String(Outcome.SessionId) && Writer.Append(",") && Writer.Key("session_token") &&
            Writer.String(Outcome.SessionToken) && Writer.Append(",") && Writer.Key("expires_in") &&
            Writer.Unsigned(Outcome.ExpiresInSeconds) && Writer.Append(",") && Writer.Key("idle_timeout") &&
            Writer.Unsigned(Outcome.IdleTimeoutSeconds) && Writer.Append(",");
        if (!PrefixOk || !AppendIdentityAndCapabilities(Writer, Identity) || !Writer.Append("}") ||
            !Writer.Good())
        {
            return std::nullopt;
        }
        return std::move(Writer).Take();
    }

    [[nodiscard]] auto SerializeSessionResponse(const BootstrapIdentity& Identity,
        const AuthSessionView& Session)
        -> std::optional<std::string>
    {
        JsonWriter Writer(2048U);
        const bool PrefixOk = Writer.Append("{") && Writer.Key("session_id") &&
            Writer.String(Session.SessionId) && Writer.Append(",") && Writer.Key("expires_in") &&
            Writer.Unsigned(Session.ExpiresInSeconds) && Writer.Append(",") &&
            Writer.Key("idle_expires_in") && Writer.Unsigned(Session.IdleExpiresInSeconds) &&
            Writer.Append(",");
        if (!PrefixOk || !AppendIdentityAndCapabilities(Writer, Identity) || !Writer.Append("}") ||
            !Writer.Good())
        {
            return std::nullopt;
        }
        return std::move(Writer).Take();
    }

    [[nodiscard]] auto SerializeMetadata(const BootstrapIdentity& Identity)
        -> std::optional<std::string>
    {
        JsonWriter Writer(2048U);
        if (!Writer.Append("{") || !AppendIdentityAndCapabilities(Writer, Identity) || !Writer.Append("}") ||
            !Writer.Good())
        {
            return std::nullopt;
        }
        return std::move(Writer).Take();
    }

    [[nodiscard]] auto SerializeRevokeAllResponse(const std::size_t RevokedCount)
        -> std::optional<std::string>
    {
        JsonWriter Writer(256U);
        const bool Ok = Writer.Append("{") && Writer.Key("status") && Writer.String("revoked_all") &&
            Writer.Append(",") && Writer.Key("revoked_count") && Writer.Unsigned(RevokedCount) &&
            Writer.Append("}") && Writer.Good();
        if (!Ok)
        {
            return std::nullopt;
        }
        return std::move(Writer).Take();
    }

} // namespace Prism::Operations::HttpDetail
