/**
 * @file Record.hpp
 * @brief 后台渲染使用的拥有型记录值与渲染入口。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/FieldKey.hpp>
#include <Prism/Foundation/Utility/Diagnose/PrefixBuf.hpp>
#include <Prism/Foundation/Utility/Diagnose/RenderMode.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogOptions.hpp>
#include <Prism/Foundation/Utility/Diagnose/SubmitAck.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace Prism::Diagnose::Detail
{
    /** @brief 可安全传入异步 backend 的拥有型字段值。 */
    struct CapturedField final
    {
        /** @brief 字段标识。 */
        FieldId Id{};
        /** @brief 决定渲染值的字段类别。 */
        FieldValueKind Kind{FieldValueKind::Unsigned};
        /** @brief 数值或枚举字段的存储值。 */
        std::uint64_t Unsigned{0U};
        /** @brief 布尔字段的存储值。 */
        bool Boolean{false};
        /** @brief 本记录拥有的字段文本。 */
        std::string Text{};
        /** @brief 字段文本是否被截断。 */
        bool Truncated{false};
    };

    /** @brief 后台从已捕获快照解码的拥有型渲染上下文。 */
    struct CapturedContext final
    {
        /** @brief 记录采用的渲染模式。 */
        RenderMode Mode{RenderMode::CompactHuman};
        /** @brief 工作线程和会话身份前缀。 */
        PrefixBuf Prefix{};
        /** @brief 按值持有的已捕获字段。 */
        std::vector<CapturedField> Fields{};
    };

    /** @brief 消息和上下文均已取得独立存储的后台记录。 */
    struct SubmissionRecord final
    {
        /** @brief 消息级别。 */
        LogLevel Level{LogLevel::Info};
        /** @brief 提交记录的序号。 */
        std::uint64_t Sequence{0U};
        /** @brief 记录时间，单位为 Unix 纪元起的毫秒。 */
        std::uint64_t TimestampMilliseconds{0U};
        /** @brief 普通或审计提交类型。 */
        SubmissionKind Kind{SubmissionKind::Ordinary};
        /** @brief 本记录拥有的消息正文。 */
        std::string Message{};
        /** @brief 消息是否在捕获或渲染时被截断。 */
        bool MessageTruncated{false};
        /** @brief 本记录拥有的渲染上下文。 */
        CapturedContext Context{};
    };

    /**
     * @brief 将 Unix 毫秒时间格式化为 UTC 前缀。
     * @param Milliseconds Unix 纪元起的毫秒数。
     * @return 带毫秒和尾随空格的前缀；时间转换或格式化失败时为空字符串。
     */
    [[nodiscard]] auto FormatHumanTimestamp(std::uint64_t Milliseconds)
        -> std::string;

    /**
     * @brief 按记录的渲染模式生成一条日志正文。
     * @param Record 调用期间借用的拥有型记录。
     * @return 人类可读文本或 JSON 文本；返回值不附加行尾换行符。
     */
    [[nodiscard]] auto BuildPayload(const SubmissionRecord& Record)
        -> std::string;
} // namespace Prism::Diagnose::Detail
