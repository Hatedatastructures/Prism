/**
 * @file Facade.hpp
 * @brief Prism 业务唯一的诊断日志入口。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Foundation/Utility/Diagnose/Submission/SubReq.hpp>
#include <Prism/Foundation/Utility/Diagnose/Submission/Slot.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogOptions.hpp>
#include <Prism/Foundation/Utility/Diagnose/SubmitAck.hpp>

#include <atomic>
#include <cstdint>
#include <format>
#include <string>
#include <tuple>
#include <utility>

namespace Prism::Diagnose
{

    namespace Detail
    {

        /**
         * @brief 检查普通日志请求是否通过级别阈值。
         * @param Configured 当前配置的阈值。
         * @param Requested 本条记录的级别。
         * @return 级别策略允许该请求时返回 true。
         */
        [[nodiscard]] inline auto IsEnabled(const LogLevel Configured, const LogLevel Requested) noexcept
            -> bool
        {
            return IsLevelEnabled(Configured, Requested);
        }

        /**
         * @brief 查询普通日志级别是否会通过当前 facade 阈值。
         * @param Requested 本条记录的级别。
         * @return backend 已安装且普通级别可通过阈值时返回 true。
         * @note 可用于避免先计算昂贵的 Debug/Trace 参数；提交时仍会再次检查阈值。
         */
        [[nodiscard]] auto IsEnabled(const LogLevel Requested) noexcept
            -> bool;

        /**
         * @brief 按该 generation context 固定阈值预检普通日志。
         * @param Context 提供可选渲染代次的上下文。
         * @param Requested 要检查的普通日志级别。
         * @return facade 开放且对应阈值允许时为 true，否则为 false；无代次时使用当前默认阈值。
         */
        [[nodiscard]] auto IsEnabled(const LogContext& Context, const LogLevel Requested) noexcept
            -> bool;

        /**
         * @brief 不等待队列地复制格式与参数快照并交给 backend，不使用同步 sink 兜底。
         * @tparam Args 格式化实参的类型包；需与编译期检查的 Format 占位符匹配。
         * @param Request 提交级别、类型和上下文；仅在同步回调内借用 Context，Audit 与 Critical 绕过普通阈值。
         * @param Format 编译期检查的 std::format 格式字符串。
         * @param Arguments 同步捕获的格式化实参；后台 worker 再执行格式化。
         * @return 提交回执；Accepted 仅表示已接收，未安装、过滤或捕获失败返回相应状态。
         * @details 关闭由 backend owner 负责。
         */
        template <typename... Args>
        [[nodiscard]] auto SubmitFormatted(SubReq Request,
                                           const std::format_string<Args...> Format,
                                           Args&&... Arguments) noexcept
            -> SubmitAck
        {
            auto& Slot = GetSubmissionSlot();
            auto Call = SubmissionCall::Try(Slot);
            if (!Call.Acquired())
            {
                if (Call.Closed())
                {
                    return {SubmissionStatus::Stopped, 0U};
                }
                Slot.AdmissionFailures.fetch_add(1U, std::memory_order_relaxed);
                return {SubmissionStatus::Dropped, 0U, {Prism::Fault::Code::ResourceUnavailable}};
            }
            const auto Submit = Slot.Submit.load(std::memory_order_relaxed);
            auto* Owner = Slot.Owner.load(std::memory_order_relaxed);
            auto Configured = static_cast<LogLevel>(Slot.Level.load(std::memory_order_acquire));
            if (Request.Context)
            {
                const auto Epoch = Request.Context->RenderEpoch();
                if (Epoch)
                {
                    Configured = Epoch->Value().Settings.Logging.Level;
                }
            }
            if (!IsEnabled(Configured, Request.Level) && Request.Kind != SubmissionKind::Audit &&
                Request.Level != LogLevel::Critical)
            {
                return {SubmissionStatus::Filtered, 0U};
            }

            const MessageInput<Args...> Input{Format, std::tie(Arguments...)};
            Request.Input = &Input;
            Request.Capture = &CaptureMessage<Args...>;
            const auto Receipt = Submit(Owner, Request);
            if (Receipt.Status == SubmissionStatus::Failed &&
                (Receipt.Failure.Code == Prism::Fault::Code::OversizedMsg ||
                 Receipt.Failure.Code == Prism::Fault::Code::InvalidArgument))
            {
                Slot.FormatFailures.fetch_add(1U, std::memory_order_relaxed);
            }
            return Receipt;
        }

    } // namespace Detail

    /**
     * @brief 为独立载体/连接在创建时捕获已安装 Diagnose epoch。
     * @return 捕获的上下文；预约失败或缺少所有者或回调时为空上下文。
     */
    [[nodiscard]] inline auto CaptureCurrentContext() noexcept
        -> LogContext
    {
        return Detail::CaptureCurrentContext();
    }

    /**
     * @brief 查询指定级别是否会通过当前已安装 backend 的阈值。
     * @param Requested 普通日志请求级别。
     * @return backend 已安装且该普通级别可通过阈值时返回 true。
     * @note 用于避免预先计算昂贵日志实参；提交时仍会再次检查状态和阈值。
     */
    [[nodiscard]] inline auto IsEnabled(const LogLevel Requested) noexcept
        -> bool
    {
        return Detail::IsEnabled(Requested);
    }

    /**
     * @brief 按当前上下文固定的代次阈值检查普通日志请求。
     * @param Context 本次同步借用的上下文；内部读取其已固定的配置代次。
     * @param Requested 本条普通日志的级别。
     * @return backend 已关闭时返回 false；否则使用所绑定代次的阈值，无代次时使用 facade 阈值。
     * @note 绑定代次时 Critical 预检也遵守该阈值；实际 Critical 提交会绕过普通阈值。
     *       不分配、不等待，实际提交仍重新检查入队状态。
     */
    [[nodiscard]] inline auto IsContextEnabled(const LogContext& Context, const LogLevel Requested) noexcept
        -> bool
    {
        return Detail::IsEnabled(Context, Requested);
    }

    /**
     * @brief 使用指定上下文提交 Trace 级别诊断记录。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Trace(const LogContext& Context, const std::format_string<Args...> Format,
                             Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Trace, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Trace 级别诊断记录。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Trace(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Trace(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Debug 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Debug(const LogContext& Context, const std::format_string<Args...> Format,
                             Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Debug, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Debug 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Debug(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Debug(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Info 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Info(const LogContext& Context, const std::format_string<Args...> Format,
                            Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Info, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Info 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Info(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Info(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Access 级别普通记录。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Access 是否通过筛选由 IsLevelEnabled 的专用规则决定。
     */
    template <typename... Args>
    [[nodiscard]] auto Access(const LogContext& Context, const std::format_string<Args...> Format,
                              Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Access, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Access 级别普通记录。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Access(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Access(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Warn 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Warn(const LogContext& Context, const std::format_string<Args...> Format,
                            Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Warn, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Warn 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Warn(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Warn(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Error 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Error(const LogContext& Context, const std::format_string<Args...> Format,
                             Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Error, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Error 级别普通日志。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Error(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Error(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交 Critical 级别普通日志。
     * @details Critical 绕过普通级别阈值。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Critical(const LogContext& Context, const std::format_string<Args...> Format,
                                Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Critical, &Context, {}, SubmissionKind::Ordinary}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交 Critical 级别普通日志。
     * @details Critical 绕过普通级别阈值。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Critical(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Critical(Context, Format, std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用指定上下文提交终态 Audit 记录。
     * @details Audit 使用 Access 级别，绕过普通阈值。
     * @tparam Args 格式化实参类型包。
     * @param Context 要附带到记录中的字段上下文。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 表示 backend 接收了请求，不代表 sink 已落盘。
     */
    template <typename... Args>
    [[nodiscard]] auto Audit(const LogContext& Context, const std::format_string<Args...> Format,
                             Args&&... Arguments) noexcept
        -> SubmitAck
    {
        return Detail::SubmitFormatted(
            Detail::SubReq{LogLevel::Access, &Context, {}, SubmissionKind::Audit}, Format,
            std::forward<Args>(Arguments)...);
    }

    /**
     * @brief 使用空上下文提交终态 Audit 记录。
     * @details Audit 使用 Access 级别，绕过普通阈值。
     * @tparam Args 格式化实参类型包。
     * @param Format 编译期检查的 std::format 格式字符串。
     * @param Arguments 与格式占位符对应的格式化实参。
     * @return 本次提交的结果；Accepted 只表示 backend 接收了请求。
     */
    template <typename... Args>
    [[nodiscard]] auto Audit(const std::format_string<Args...> Format, Args&&... Arguments) noexcept
        -> SubmitAck
    {
        const auto Context = LogContext::Empty();
        return Audit(Context, Format, std::forward<Args>(Arguments)...);
    }

} // namespace Prism::Diagnose
