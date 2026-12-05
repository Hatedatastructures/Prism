/** @file SubReq.hpp
 * @brief facade 到 backend 的同步借用请求；快照在提交返回前完成。
 */
#pragma once
#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Foundation/Utility/Diagnose/Submission/Message.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogOptions.hpp>
#include <Prism/Foundation/Utility/Diagnose/SubmitAck.hpp>
#include <format>
#include <tuple>
#include <string_view>

namespace Prism::Diagnose::Detail
{
    /**
     * @brief 编译期格式参数的同步借用入口，不越过 callback 返回点。
     * @tparam Args 格式化实参的类型。
     */
    template <typename... Args>
    struct MessageInput final
    {
        /** @brief 与实参类型匹配的编译期检查格式字符串。 */
        std::format_string<Args...> Format;
        /** @brief 同步捕获时借用的实参引用元组。 */
        std::tuple<Args&...> Values;
    };

    /**
     * @brief 同步捕获格式与实参到消息快照。
     * @tparam Args 格式化实参的类型。
     * @param[out] Output 接收捕获结果的消息快照；捕获开始时会重置旧内容。
     * @param Input 非空且指向匹配 Args 的 MessageInput，调用期间须保持有效。
     * @param Limits 同步借用的消息格式和工作量限制。
     * @return 捕获和校验成功时无故障；参数无效或超出预算时返回相应故障。
     */
    template <typename... Args>
    [[nodiscard]] auto CaptureMessage(DelayMsg& Output, const void* Input,
                                      const FmtLimits& Limits) noexcept
        -> Prism::Fault::Failure
    {
        const auto& Value = *static_cast<const MessageInput<Args...>*>(Input);
        return Output.template Capture<Args...>(Value.Format, Value.Values, Limits);
    }

    /** @brief 类型化元数据与消息捕获操作；输入同步借用，代次 pin 按值持有。 */
    struct SubReq final
    {
        /** @brief 请求的日志级别。 */
        LogLevel Level{LogLevel::Info};
        /** @brief 同步借用的字段上下文；为空时 backend 不接收请求。 */
        const LogContext* Context{nullptr};
        /** @brief 无捕获回调时同步复制的消息文本。 */
        std::string_view Message{};
        /** @brief 普通记录或审计记录。 */
        SubmissionKind Kind{SubmissionKind::Ordinary};
        /** @brief 捕获回调同步借用的类型化输入；使用捕获回调时须有效。 */
        const void* Input{nullptr};
        /**
         * @brief 可选的消息快照捕获回调。
         * @param Message 在调用期间填充的消息快照。
         * @param Input 调用期间借用的类型化输入。
         * @param Limits 调用期间借用的格式限制。
         * @return 捕获成功时返回成功值，否则返回失败。
         */
        Prism::Fault::Failure (*Capture)(DelayMsg& Message, const void* Input,
                                         const FmtLimits& Limits) noexcept {nullptr};
        /** @brief 提交时按值持有的渲染代次 pin。 */
        Prism::Diagnose::RenderEpochPin Epoch{};
    };
}
