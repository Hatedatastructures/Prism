/**
 * @file Readings.cpp
 * @brief 严格解析管理 API 历史、公开目录和当前额度参数。
 */
#include <Prism/Application/Admin/Routes/Admin.hpp>
#include <Prism/Application/Admin/Routes/RequestParser.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <initializer_list>
#include <string>
#include <utility>

namespace Prism::Operations::RouteDispatch
{
    namespace
    {
        using Scope = Prism::Statistics::HistoryScope;
        using Metric = Prism::Statistics::HistoryMetric;
        using RequestParserDetail::ParseUnsigned;

        /** @brief 判断参数是否全在允许清单中。 */
        [[nodiscard]] auto Allowed(const TargetParts& Parts, std::initializer_list<std::string_view> Names)
            -> bool
        {
            for (std::size_t Index = 0; Index < Parts.ParameterCount; ++Index)
            {
                const auto Name = Parts.Parameters[Index].Name;
                if (Name == "correlation")
                {
                    continue;
                }
                if (std::ranges::find(Names, Name) == Names.end())
                {
                    return false;
                }
            }
            return true;
        }

        [[nodiscard]] auto Text(const TargetParts& Parts, const std::string_view Key)
            -> std::string
        {
            const auto Input = FindParameter(Parts, Key).value_or("");
            std::string Result;
            Result.reserve(Input.size());
            for (std::size_t Index = 0; Index < Input.size(); ++Index)
            {
                auto Value = static_cast<unsigned char>(Input[Index]);
                if (Value == '%')
                {
                    if (Input.size() - Index < 3U)
                    {
                        return {};
                    }
                    const auto* Digits = Input.data() + Index + 1U;
                    const auto Parsed = std::from_chars(Digits, Digits + 2, Value, 16);
                    const bool Decoded = Parsed.ec == std::errc{} && Parsed.ptr == Digits + 2;
                    if (!Decoded)
                    {
                        return {};
                    }
                    Index += 2U;
                }
                else if (Value == '+')
                {
                    Value = ' ';
                }
                if (Value < 32U || Value == 127U)
                {
                    return {};
                }
                Result.push_back(static_cast<char>(Value));
            }
            return Result;
        }

        /** @brief 校验管理 API 请求中的毫秒精度 UTC 时间格式。 */
        [[nodiscard]] auto IsUtcTime(const std::string_view Input) noexcept
            -> bool
        {
            return Input.size() == 24U && Input[4] == '-' && Input[7] == '-' && Input[10] == 'T' &&
                Input[13] == ':' && Input[16] == ':' && Input[19] == '.' && Input[23] == 'Z';
        }

        [[nodiscard]] auto ReadTime(const std::string_view Input, std::uint64_t& Result)
            -> bool
        {
            if (!IsUtcTime(Input))
            {
                return false;
            }
            unsigned Year{};
            unsigned Month{};
            unsigned Day{};
            unsigned Hour{};
            unsigned Minute{};
            unsigned Second{};
            unsigned Fraction{};
            const bool Parsed = ParseUnsigned(Input.substr(0, 4), Year) && Year >= 1970U &&
                ParseUnsigned(Input.substr(5, 2), Month) && ParseUnsigned(Input.substr(8, 2), Day) &&
                ParseUnsigned(Input.substr(11, 2), Hour) && Hour < 24U &&
                ParseUnsigned(Input.substr(14, 2), Minute) && Minute < 60U &&
                ParseUnsigned(Input.substr(17, 2), Second) && Second < 60U &&
                ParseUnsigned(Input.substr(20, 3), Fraction);
            if (!Parsed)
            {
                return false;
            }
            const auto Date = std::chrono::year{static_cast<int>(Year)} / Month / Day;
            if (!Date.ok())
            {
                return false;
            }
            const auto Days = std::chrono::sys_days{Date}.time_since_epoch().count();
            Result = static_cast<std::uint64_t>(Days) * 86'400'000U +
                ((Hour * 60U + Minute) * 60U + Second) * 1000U + Fraction;
            return true;
        }

        [[nodiscard]] auto ReadScope(const std::string_view Name)
            -> std::optional<Scope>
        {
            static constexpr std::array Values{
                std::pair{"process", Scope::Process}, std::pair{"worker", Scope::Worker},
                std::pair{"account", Scope::Account}, std::pair{"group", Scope::Group},
                std::pair{"ingress", Scope::Ingress}, std::pair{"protocol_type", Scope::ProtocolType},
                std::pair{"protocol_instance", Scope::ProtocolInstance}};
            for (const auto& [TextValue, Value] : Values)
            {
                if (Name == TextValue)
                {
                    return Value;
                }
            }
            return std::nullopt;
        }

        [[nodiscard]] auto ReadMetric(const std::string_view Name)
            -> std::optional<Metric>
        {
            if (Name == "traffic")
            {
                return Metric::Traffic;
            }
            if (Name == "recognition_admission")
            {
                return Metric::RecognitionAdmission;
            }
            if (Name == "dns_resolution")
            {
                return Metric::DnsResolution;
            }
            if (Name == "tcp_connect")
            {
                return Metric::TcpConnect;
            }
            return std::nullopt;
        }

        [[nodiscard]] auto ReadHistory(const TargetParts& Parts)
            -> std::optional<HistoryRead>
        {
            Prism::Statistics::HistoryQuery Select;
            const auto Resource = ReadScope(FindParameter(Parts, "scope").value_or(""));
            const bool Valid = Resource && ReadTime(Text(Parts, "from"), Select.From) &&
                ReadTime(Text(Parts, "to"), Select.To) &&
                TargetParameterReader(Parts).Unsigned("max_points", std::size_t{1'200U}, Select.MaxPoints) &&
                Prism::Statistics::ValidHistoryQuery(Select) &&
                Select.To - Select.From <= Prism::Statistics::HistoryRetention;
            if (!Valid)
            {
                return std::nullopt;
            }
            Select.Scope = *Resource;
            if (Parts.Segments[1] == "History")
            {
                const auto What = ReadMetric(FindParameter(Parts, "metric").value_or("traffic"));
                Select.Key = Text(Parts, "key");
                const bool Single = Allowed(Parts, {"scope", "key", "from", "to", "metric", "max_points"}) &&
                    What && !Select.Key.empty() && Select.Key.size() <= 256U;
                if (!Single)
                {
                    return std::nullopt;
                }
                Select.Metric = *What;
                return HistoryRead{{std::move(Select)}};
            }
            const bool Batch = Allowed(Parts, {"scope", "from", "to", "max_points",
                "key0", "key1", "key2", "key3", "key4", "key5"}) && Select.MaxPoints <= 180U;
            if (!Batch)
            {
                return std::nullopt;
            }
            HistoryRead Result;
            for (std::size_t Index = 0; Index < 6U; ++Index)
            {
                const auto Key = "key" + std::to_string(Index);
                if (!FindParameter(Parts, Key))
                {
                    continue;
                }
                Select.Key = Text(Parts, Key);
                const bool Next = !Select.Key.empty() && Select.Key.size() <= 256U &&
                    Result.Queries.size() == Index * 2U;
                if (!Next)
                {
                    return std::nullopt;
                }
                Select.Metric = Metric::Traffic;
                Result.Queries.push_back(Select);
                Select.Metric = Metric::RecognitionAdmission;
                Result.Queries.push_back(Select);
            }
            if (Result.Queries.empty())
            {
                return std::nullopt;
            }
            return Result;
        }
    } // namespace

    auto MakeReadingRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>
    {
        ManagementQueryValue Value;
        if (Parts.Segments[1] == "AccountUsage")
        {
            auto Key = Text(Parts, "account_key");
            const bool Valid = Allowed(Parts, {"account_key", "cycle"}) && !Key.empty() &&
                Key.size() <= 256U && FindParameter(Parts, "cycle") == "current";
            if (!Valid)
            {
                return std::unexpected(RouteFailure{400, "bad_usage_query"});
            }
            Value = UsageRead{std::move(Key)};
        }
        else if (Parts.Segments[1] == "Search")
        {
            SearchRead Read;
            Read.Text = Text(Parts, "q");
            const bool Valid = Allowed(Parts, {"q", "limit"}) && !Read.Text.empty() &&
                Read.Text.size() <= 256U && TargetParameterReader(Parts).Unsigned("limit",
                    std::size_t{20U}, Read.Limit) && Read.Limit && Read.Limit <= 20U;
            if (!Valid)
            {
                return std::unexpected(RouteFailure{400, "bad_search"});
            }
            Value = std::move(Read);
        }
        else
        {
            auto Read = ReadHistory(Parts);
            if (!Read)
            {
                return std::unexpected(RouteFailure{400, "bad_history_query"});
            }
            Value = std::move(*Read);
        }
        return RouteValue{Query{ManagementQuery{Correlation, std::move(Value)}}};
    }
} // namespace Prism::Operations::RouteDispatch
