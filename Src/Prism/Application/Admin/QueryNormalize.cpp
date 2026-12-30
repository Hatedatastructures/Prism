/**
 * @file QueryNormalize.cpp
 * @brief 查询页边界归一化实现。
 */
#include <Prism/Application/Admin/Detail/QueryNormalize.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>

namespace Prism::Operations::Detail
{
    namespace
    {
        template <typename Value>
        [[nodiscard]] auto PageBoundsForQueryValue(const Value& ValueObject)
            -> std::optional<std::pair<std::uint64_t, std::size_t>>
        {
            using ValueType = std::remove_cvref_t<Value>;
            if constexpr (std::is_same_v<ValueType, ManagementQuery>)
            {
                const auto* Events = std::get_if<EventsRead>(&ValueObject.Value);
                if (Events != nullptr)
                {
                    return PageBoundsFor(*Events);
                }
                return std::nullopt;
            }
            else
            {
                return PageBoundsFor(ValueObject);
            }
        }

        [[nodiscard]] auto PageBounds(const Query& QueryValue)
            -> std::optional<std::pair<std::uint64_t, std::size_t>>
        {
            return std::visit([](const auto& ValueObject) { return PageBoundsForQueryValue(ValueObject); },
                QueryValue.Value);
        }
    } // namespace

    [[nodiscard]] auto NormalizeQueryResult(const Query& QueryValue, QueryRes Result)
        -> QueryRes
    {
        const auto Bounds = PageBounds(QueryValue);
        if (Bounds)
        {
            std::visit(
                [&Bounds](auto& Payload)
                {
                    using PayloadType = std::remove_cvref_t<decltype(Payload)>;
                    if constexpr (IsPage<PayloadType>::value)
                    {
                        Payload = NormalizePage(std::move(Payload), Bounds->first, Bounds->second);
                    }
                },
                Result.Value);
        }

        const auto* Management = std::get_if<ManagementQuery>(&QueryValue.Value);
        const EventsRead* Events = nullptr;
        if (Management != nullptr)
        {
            Events = std::get_if<EventsRead>(&Management->Value);
        }
        if (Events != nullptr)
        {
            if (!Events->IncludeDetails)
            {
                std::visit([](auto& Payload) { ClearEventDetails(Payload); }, Result.Value);
            }
        }
        return Result;
    }
} // namespace Prism::Operations::Detail
