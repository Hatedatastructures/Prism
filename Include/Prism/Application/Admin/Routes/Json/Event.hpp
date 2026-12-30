/**
 * @file Event.hpp
 * @brief 管理事件 severity、详情与丢失区间的 JSON owner。
 */
#pragma once

#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <string_view>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 映射事件环记录的实际分类。
     * @param Value 待转换的事件类别。
     * @return 对应的静态名称；未知枚举值返回 unknown。
     */
    [[nodiscard]] auto EventKindName(const Prism::Statistics::EventKind Value)
        -> std::string_view;

    /**
     * @brief 映射事件环记录的实际目标作用域。
     * @param Value 待转换的作用域。
     * @return 对应的静态名称；未知枚举值返回 unknown。
     */
    [[nodiscard]] auto EventScopeName(const Prism::Statistics::Scope Value)
        -> std::string_view;

    /**
     * @brief 映射 EventRing producer 显式写入的真实 severity 枚举。
     * @param Value 待转换的事件严重程度。
     * @return 对应的静态名称；未知枚举值返回 unknown。
     */
    [[nodiscard]] auto EventSeverityName(const Prism::Statistics::EventSeverity Value)
        -> std::string_view;

    /**
     * @brief 同步构建事件值；输入只在本次写入期间借用，不持有事件或日志 owner。
     * @param[in,out] Writer 接收事件 JSON 的写入器。
     * @param Value 同步借用的事件快照。
     * @param IncludeDetails 是否输出事件详情字段。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendEvent(JsonWriter& Writer, const EventSnapshot& Value, const bool IncludeDetails)
        -> bool;

    /**
     * @brief 输出真实事件页和丢失区间，并标明服务端支持 severity 过滤。
     * @param[in,out] Writer 接收事件页 JSON 的写入器。
     * @param Page 同步借用的事件页。
     * @param IncludeDetails 是否输出各事件详情。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendEventPage(JsonWriter& Writer, const Prism::Statistics::EventPage& Page,
        const bool IncludeDetails)
        -> bool;
} // namespace Prism::Operations::HttpDetail
