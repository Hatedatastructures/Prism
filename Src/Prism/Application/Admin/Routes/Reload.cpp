/**
 * @file Reload.cpp
 * @brief 受限重载 envelope 解析实现。
 */
#include <Prism/Application/Admin/Http/Limits.hpp>
#include <Prism/Application/Admin/Routes/Reload.hpp>

#include <Prism/Application/Admin/Routes/RequestParser.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <utility>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <system_error>

namespace Prism::Operations
{
    namespace
    {
        [[nodiscard]] auto IsWhitespace(const char Value) noexcept
            -> bool
        {
            return Value == ' ' || Value == '\t' || Value == '\r' || Value == '\n';
        }

        auto SkipWhitespace(const std::string_view Input, std::size_t& Offset) noexcept
            -> void
        {
            while (Offset < Input.size() && IsWhitespace(Input[Offset]))
            {
                ++Offset;
            }
        }

        [[nodiscard]] auto ParseString(const std::string_view Input, std::size_t& Offset, std::string& Output)
            -> bool
        {
            if (Offset >= Input.size() || Input[Offset] != '"')
            {
                return false;
            }
            ++Offset;
            Output.clear();
            while (Offset < Input.size())
            {
                const auto Character = static_cast<unsigned char>(Input[Offset++]);
                if (Character == '"')
                {
                    return true;
                }
                if (Character < 0x20U)
                {
                    return false;
                }
                if (Character != '\\')
                {
                    Output.push_back(static_cast<char>(Character));
                    continue;
                }
                if (Offset >= Input.size())
                {
                    return false;
                }
                const char Escaped = Input[Offset++];
                if (Escaped == '"' || Escaped == '\\' || Escaped == '/')
                {
                    Output.push_back(Escaped);
                }
                else if (Escaped == 'b')
                    Output.push_back('\b');
                else if (Escaped == 'f')
                    Output.push_back('\f');
                else if (Escaped == 'n')
                    Output.push_back('\n');
                else if (Escaped == 'r')
                    Output.push_back('\r');
                else if (Escaped == 't')
                    Output.push_back('\t');
                else if (Escaped == 'u')
                {
                    if (Input.size() - Offset < 4U)
                    {
                        return false;
                    }
                    std::uint32_t Codepoint{};
                    for (std::size_t Index = 0; Index < 4U; ++Index)
                    {
                        const char Digit = Input[Offset++];
                        std::uint32_t Value{};
                        if (Digit >= '0' && Digit <= '9')
                            Value = static_cast<std::uint32_t>(Digit - '0');
                        else if (Digit >= 'a' && Digit <= 'f')
                            Value = static_cast<std::uint32_t>(Digit - 'a' + 10);
                        else if (Digit >= 'A' && Digit <= 'F')
                            Value = static_cast<std::uint32_t>(Digit - 'A' + 10);
                        else
                            return false;
                        Codepoint = (Codepoint << 4U) | Value;
                    }
                    if (Codepoint > 0x7fU)
                    {
                        return false;
                    }
                    Output.push_back(static_cast<char>(Codepoint));
                }
                else
                {
                    return false;
                }
            }
            return false;
        }

        [[nodiscard]] auto SkipValue(const std::string_view Input, std::size_t& Offset,
            const char RequiredOpening)
            -> bool
        {
            if (Offset >= Input.size() || Input[Offset] != RequiredOpening)
            {
                return false;
            }
            std::array<char, 64> Closers{};
            std::size_t Depth = 0U;
            bool InString = false;
            bool Escaped = false;
            for (; Offset < Input.size(); ++Offset)
            {
                const char Character = Input[Offset];
                if (InString)
                {
                    if (Escaped)
                    {
                        Escaped = false;
                    }
                    else if (Character == '\\')
                    {
                        Escaped = true;
                    }
                    else if (Character == '"')
                    {
                        InString = false;
                    }
                    else if (static_cast<unsigned char>(Character) < 0x20U)
                    {
                        return false;
                    }
                    continue;
                }
                if (Character == '"')
                {
                    InString = true;
                    continue;
                }
                if (Character == '{' || Character == '[')
                {
                    if (Depth == Closers.size())
                    {
                        return false;
                    }
                    if (Character == '{')
                    {
                        Closers[Depth++] = '}';
                    }
                    else
                    {
                        Closers[Depth++] = ']';
                    }
                    continue;
                }
                if (Character == '}' || Character == ']')
                {
                    if (Depth == 0U || Closers[Depth - 1U] != Character)
                    {
                        return false;
                    }
                    --Depth;
                    if (Depth == 0U)
                    {
                        ++Offset;
                        return true;
                    }
                }
            }
            return false;
        }

        [[nodiscard]] auto ParseBaseGeneration(const std::string_view Text, Prism::GenerationId& Generation)
            -> bool
        {
            if (Text.empty())
            {
                return false;
            }
            std::uint64_t Value{};
            const auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value, 10);
            if (Error != std::errc{} || End != Text.data() + Text.size() || Value == 0U)
            {
                return false;
            }
            Generation = Prism::GenerationId{Value};
            return true;
        }

    } // namespace

    /** @brief 解析 mode/base_generation/configuration；重复或未知顶层键一律拒绝。 */
    [[nodiscard]] auto ParseReloadDocument(const std::string_view Json)
        -> std::expected<ReloadDocument, ReloadDocumentError>
    {
        if (Json.size() > MaxReloadBodyBytes)
        {
            return std::unexpected(ReloadDocumentError::Oversized);
        }
        std::size_t Offset = 0U;
        SkipWhitespace(Json, Offset);
        if (Offset >= Json.size() || Json[Offset++] != '{')
        {
            return std::unexpected(ReloadDocumentError::Malformed);
        }
        ReloadDocument Result;
        bool ModeSeen = false;
        bool BaseSeen = false;
        bool ConfigurationSeen = false;
        bool First = true;
        while (true)
        {
            SkipWhitespace(Json, Offset);
            if (Offset < Json.size() && Json[Offset] == '}')
            {
                ++Offset;
                break;
            }
            if (!First)
            {
                if (Offset >= Json.size() || Json[Offset++] != ',')
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                SkipWhitespace(Json, Offset);
            }
            First = false;
            std::string Key;
            if (!ParseString(Json, Offset, Key))
            {
                return std::unexpected(ReloadDocumentError::Malformed);
            }
            SkipWhitespace(Json, Offset);
            if (Offset >= Json.size() || Json[Offset++] != ':')
            {
                return std::unexpected(ReloadDocumentError::Malformed);
            }
            SkipWhitespace(Json, Offset);
            if (Key == "mode")
            {
                if (ModeSeen)
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                ModeSeen = true;
                std::string Mode;
                if (!ParseString(Json, Offset, Mode))
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                if (Mode == "validate_only")
                    Result.Mode = ReloadMode::ValidateOnly;
                else if (Mode == "apply")
                    Result.Mode = ReloadMode::Apply;
                else if (Mode == "apply_and_persist")
                    Result.Mode = ReloadMode::ApplyAndPersist;
                else
                    return std::unexpected(ReloadDocumentError::Malformed);
            }
            else if (Key == "base_generation")
            {
                if (BaseSeen)
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                BaseSeen = true;
                std::string Base;
                if (!ParseString(Json, Offset, Base) || !ParseBaseGeneration(Base, Result.BaseGeneration))
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
            }
            else if (Key == "configuration")
            {
                if (ConfigurationSeen)
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                ConfigurationSeen = true;
                const auto Begin = Offset;
                if (!SkipValue(Json, Offset, '{'))
                {
                    return std::unexpected(ReloadDocumentError::Malformed);
                }
                Result.ConfigurationJson.assign(Json.substr(Begin, Offset - Begin));
            }
            else
            {
                return std::unexpected(ReloadDocumentError::Malformed);
            }
            SkipWhitespace(Json, Offset);
            if (Offset < Json.size() && Json[Offset] == '}')
            {
                ++Offset;
                break;
            }
            if (Offset >= Json.size() || Json[Offset] != ',')
            {
                return std::unexpected(ReloadDocumentError::Malformed);
            }
        }
        SkipWhitespace(Json, Offset);
        if (Offset != Json.size() || !ModeSeen || !BaseSeen || !ConfigurationSeen)
        {
            return std::unexpected(ReloadDocumentError::Malformed);
        }
        return Result;
    }

    namespace
    {
        /** @brief 跳过空白并按顺序消费一个 JSON 结构字符。 */
        [[nodiscard]] auto TakeCharacter(const std::string_view Json, std::size_t& Offset, const char Expected)
            -> bool
        {
            SkipWhitespace(Json, Offset);
            return Offset < Json.size() && Json[Offset++] == Expected;
        }

        /** @brief 检查幂等键的长度及字符，阻止控制字符进入账本。 */
        [[nodiscard]] auto IsRequestKey(const std::string_view Key) noexcept
            -> bool
        {
            return Key.size() >= 16U && Key.size() <= 96U &&
                std::ranges::all_of(Key, [](const unsigned char Value)
                {
                    return (Value >= '0' && Value <= '9') || (Value >= 'a' && Value <= 'z') ||
                        (Value >= 'A' && Value <= 'Z') || Value == '-' || Value == '_';
                });
        }

        /** @brief 拒绝空白原因、控制字符和过长文本。 */
        [[nodiscard]] auto IsPlainText(const std::string_view Text, const std::size_t Limit) noexcept
            -> bool
        {
            return Text.size() <= Limit && Text.find_first_not_of(' ') != std::string_view::npos &&
                std::ranges::none_of(Text, [](const unsigned char Value) { return Value < 32U || Value == 127U; });
        }
    } // namespace

    auto ParseAdjustment(const std::string_view Json, const std::string_view RequestKey)
        -> std::optional<AdjustCommand>
    {
        constexpr std::array<std::string_view, 7U> Names{"account_key", "generation", "cycle_start",
            "revision", "kind", "bytes", "reason"};
        const bool Valid = Json.size() <= 4096U && IsRequestKey(RequestKey);
        if (!Valid)
        {
            return std::nullopt;
        }
        std::array<std::string, Names.size()> Fields;
        std::size_t Offset{0};
        for (std::size_t Index = 0; Index < Names.size(); ++Index)
        {
            char Separator = ',';
            if (Index == 0U)
            {
                Separator = '{';
            }
            if (!TakeCharacter(Json, Offset, Separator))
            {
                return std::nullopt;
            }
            SkipWhitespace(Json, Offset);
            std::string Name;
            if (!ParseString(Json, Offset, Name) || !TakeCharacter(Json, Offset, ':'))
            {
                return std::nullopt;
            }
            const auto Found = std::ranges::find(Names, Name);
            if (Found == Names.end())
            {
                return std::nullopt;
            }
            SkipWhitespace(Json, Offset);
            auto& Value = Fields[static_cast<std::size_t>(Found - Names.begin())];
            const bool Unique = Value.empty() && ParseString(Json, Offset, Value) && !Value.empty();
            if (!Unique)
            {
                return std::nullopt;
            }
        }
        if (!TakeCharacter(Json, Offset, '}'))
        {
            return std::nullopt;
        }
        SkipWhitespace(Json, Offset);
        AdjustCommand Value;
        const bool Complete = Offset == Json.size() && IsPlainText(Fields[0], 256U) &&
            ParseBaseGeneration(Fields[1], Value.Generation) &&
            RequestParserDetail::ParseUnsigned(Fields[2], Value.CycleStart) &&
            Value.CycleStart <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()) &&
            RequestParserDetail::ParseUnsigned(Fields[3], Value.Revision) &&
            RequestParserDetail::ParseUnsigned(Fields[5], Value.Bytes) && Value.Bytes != 0U &&
            IsPlainText(Fields[6], 512U);
        if (!Complete)
        {
            return std::nullopt;
        }
        if (Fields[4] == "release_uncertain")
        {
            Value.Kind = AdjustKind::ReleaseUncertain;
        }
        else if (Fields[4] != "add_allowance")
        {
            return std::nullopt;
        }
        Value.Key = std::move(Fields[0]);
        Value.Reason = std::move(Fields[6]);
        Value.RequestKey = RequestKey;
        return Value;
    }

} // namespace Prism::Operations
