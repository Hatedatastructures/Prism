/**
 * @file QueryNormalize.hpp
 * @brief Prism 管理查询页的边界归一化与敏感事件裁剪。
 */

#pragma once

#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>

namespace Prism::Operations
{
    namespace Detail
    {

        /**
         * @brief 默认将类型识别为非分页结果。
         * @tparam Value 待识别的结果类型。
         */
        template <typename Value>
        struct IsPage : std::false_type
        {
        };

        /**
         * @brief 将通用分页模型识别为分页结果。
         * @tparam Value 分页中的元素类型。
         */
        template <typename Value>
        struct IsPage<Page<Value>> : std::true_type
        {
        };

        /** @brief 将事件分页模型识别为分页结果。 */
        template <>
        struct IsPage<Prism::Statistics::EventPage> : std::true_type
        {
        };

        /**
         * @brief 读取分页条目的游标。
         * @tparam Value 事件快照或带 Id 的条目类型。
         * @param ValueObject 同步借用的条目。
         * @return 事件序号或其他条目的数值标识。
         */
        template <typename Value>
        [[nodiscard]] auto CursorOf(const Value& ValueObject) noexcept
            -> std::uint64_t
        {
            if constexpr (std::is_same_v<std::remove_cvref_t<Value>, EventSnapshot>)
            {
                return ValueObject.Sequence;
            }
            else
            {
                return ValueObject.Id.Value();
            }
        }

        /**
         * @brief 按游标和上限裁剪分页条目。
         * @tparam Value 通用分页或事件分页类型。
         * @param ValuePage 按值接收的原始分页。
         * @param Cursor 不再返回的起始游标。
         * @param Limit 最多保留的条目数。
         * @return 保留顺序的分页；空页沿用输入游标，存在未返回项时标记 HasMore。
         * @note 事件分页保留最早游标和丢失信息。
         */
        template <typename Value>
        [[nodiscard]] auto NormalizePage(Value ValuePage, const std::uint64_t Cursor, const std::size_t Limit)
            -> Value
        {
            Value Result;
            if constexpr (std::is_same_v<Value, Prism::Statistics::EventPage>)
            {
                Result.EarliestCursor = ValuePage.EarliestCursor;
                Result.Lost = ValuePage.Lost;
                Result.LostRanges = std::move(ValuePage.LostRanges);
            }
            Result.HasMore = ValuePage.HasMore;
            for (auto& Item : ValuePage.Items)
            {
                if (CursorOf(Item) <= Cursor)
                {
                    continue;
                }
                if (Limit == 0)
                {
                    Result.HasMore = true;
                    break;
                }
                if (Result.Items.size() >= Limit)
                {
                    Result.HasMore = true;
                    break;
                }
                Result.Items.push_back(std::move(Item));
            }

            if (Result.Items.empty())
            {
                Result.NextCursor = Cursor;
            }
            else
            {
                Result.NextCursor = CursorOf(Result.Items.back());
            }
            return Result;
        }

        /**
         * @brief 从带分页字段的查询读取边界。
         * @tparam Value 待检查的查询值类型。
         * @param ValueObject 同步借用的查询值。
         * @return 有分页字段时返回游标和有界上限，否则返回空值。
         */
        template <typename Value>
        [[nodiscard]] auto PageBoundsFor(const Value& ValueObject)
            -> std::optional<std::pair<std::uint64_t, std::size_t>>
        {
            if constexpr (requires {
                              ValueObject.Page.Cursor;
                              ValueObject.Page.Limit;
                          })
                return std::pair{ValueObject.Page.Cursor, ValueObject.Page.BoundedLimit()};
            else
                return std::nullopt;
        }

        /**
         * @brief 清空事件分页中每条事件的详情。
         * @tparam Value 查询载荷类型。
         * @param[in,out] Payload 同步借用的载荷；非事件分页不变。
         */
        template <typename Value>
        auto ClearEventDetails(Value& Payload)
            -> void
        {
            if constexpr (std::is_same_v<std::remove_cvref_t<Value>, Prism::Statistics::EventPage>)
            {
                for (auto& EventValue : Payload.Items)
                    EventValue.Detail.clear();
            }
        }

        /**
         * @brief 根据查询分页边界和详情选项归一化结果。
         * @param QueryValue 同步借用的查询。
         * @param Result 按值接收并可能裁剪的结果。
         * @return 裁剪分页、按需清空事件详情后的结果。
         */
        [[nodiscard]] auto NormalizeQueryResult(const Query& QueryValue, QueryRes Result)
            -> QueryRes;

    } // namespace Detail

} // namespace Prism::Operations
