/** @file Writer.hpp
 * @brief recognition、认证与目标日志的无分配观察 writer。
 */
#pragma once
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Session/Trace/State.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <format>
#include <memory>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Contract
{
    struct ProtocolDataPlane;
}

namespace Prism::Runtime::SessionSupport
{
    /** @brief 指定日志级别并借用日志上下文。 */
    struct LogTarget final
    {
        /** @brief 日志提交使用的级别。 */
        Prism::Diagnose::LogLevel Level;
        /** @brief 调用期间借用的诊断上下文。 */
        const Prism::Diagnose::LogContext& Context;
    };

    /** @brief 借用识别结果和字符串以组织识别日志参数；引用须保持有效至提交返回。 */
    struct RecognitionLogRequest final
    {
        /** @brief 建议使用的日志级别。 */
        Prism::Diagnose::LogLevel Level;
        /** @brief 借用的识别或认证阶段名。 */
        std::string_view Stage;
        /** @brief 借用的识别结果。 */
        const Prism::Recognition::RecognizeResult& Result;
        /** @brief 此次观察关联的故障码。 */
        Prism::Fault::Code FaultCode;
        /** @brief 识别协议未知时可使用的借用协议名。 */
        std::string_view ProtocolOverride{};
        /** @brief 可选的原生错误；优先于结果中的原生错误。 */
        std::error_code NativeError{};
    };

    /** @brief 借用字符串以组织识别失败日志参数；引用须保持有效至提交返回。 */
    struct RecognitionFailureRequest final
    {
        /** @brief 日志级别与借用的诊断上下文。 */
        LogTarget Target;
        /** @brief 借用的事件名称。 */
        std::string_view Event;
        /** @brief 借用的协议名称。 */
        std::string_view Protocol;
        /** @brief 借用的故障码文本。 */
        std::string_view FaultCode;
        /** @brief 可选的借用失败原因文本。 */
        std::string_view Reason;
        /** @brief 可选的借用原生错误文本。 */
        std::string_view Error;
        /** @brief 原生错误文本是否被截断。 */
        bool ErrorTruncated{false};
    };

    /** @brief 同步借用业务值，提交返回后 backend 不 pin 业务 session。 */
    class LogWriter final
    {
    public:
        /** @brief 创建未绑定会话状态的日志写入器。 */
        LogWriter() = default;

        /**
         * @brief 接管会话日志状态和识别 profile 的共享句柄。
         * @param State 会话日志状态；为空时不提交会话观察。
         * @param Profile 可选的识别 profile。
         */
        LogWriter(std::shared_ptr<LogState> State, Prism::Recognition::SharedProfile Profile)
            : State_(std::move(State)), Profile_(std::move(Profile))
        {
        }

        /**
         * @brief 根据识别结果提交观察日志。
         * @param Request 包含借用结果、阶段和错误的请求；借用至提交返回。
         * @note 普通观察失败不改写业务状态。
         */
        auto WriteRecognition(const RecognitionLogRequest Request) noexcept
            -> void;

        /**
         * @brief 同步账户与协议元信息，并在 Debug 级别记录认证细节。
         * @param Plane 协议接入结果，借用至本次提交返回。
         * @param Peer 对端地址，借用至本次提交返回。
         * @param Carrier 可选的承载载体名称，借用至本次提交返回。
         * @note 会话状态为空时不提交。
         */
        auto WriteAuthenticationInfo(const Prism::Contract::ProtocolDataPlane& Plane, std::string_view Peer,
            std::string_view Carrier = {}) noexcept
            -> void;

        /**
         * @brief 同步连接摘要并在 Info 级别记录代理连接建立。
         * @param Plane 协议交付的目标和身份，借用至本次提交返回。
         * @param Peer 对端地址，借用至本次提交返回。
         * @param Carrier 可选的承载载体名称，借用至本次提交返回。
         * @note 流目标缺失且非多路复用或包会话时不提交。
         */
        auto WriteRequestInfo(const Prism::Contract::ProtocolDataPlane& Plane, std::string_view Peer,
            std::string_view Carrier = {}) noexcept
            -> void;

        /**
         * @brief 按指定级别提交格式化日志。
         * @tparam Args 格式参数的类型。
         * @param Target 借用的日志上下文和日志级别。
         * @param Format 编译期检查的格式字符串。
         * @param Arguments 调用期间借用的格式参数。
         * @return 后端提交回执；关闭或未知级别时返回过滤状态。
         */
        template <typename... Args>
        [[nodiscard]] static auto WriteLog(const LogTarget Target, const std::format_string<Args...> Format,
            Args&&... Arguments) noexcept
            -> Prism::Diagnose::SubmitAck
        {
            const auto Level = Target.Level;
            const auto& Context = Target.Context;
            using Prism::Diagnose::LogLevel;
            switch (Level)
            {
            case LogLevel::Trace:
                return Prism::Diagnose::Trace(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Debug:
                return Prism::Diagnose::Debug(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Info:
                return Prism::Diagnose::Info(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Access:
                return Prism::Diagnose::Access(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Warn:
                return Prism::Diagnose::Warn(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Error:
                return Prism::Diagnose::Error(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Critical:
                return Prism::Diagnose::Critical(Context, Format, std::forward<Args>(Arguments)...);
            case LogLevel::Off:
                return {Prism::Diagnose::SubmissionStatus::Filtered, 0U};
            }
            return {Prism::Diagnose::SubmissionStatus::Filtered, 0U};
        }

        /**
         * @brief 借用持有的会话日志状态句柄。
         * @return 共享指针的只读引用，有效期不超过本写入器；句柄可为空。
         */
        [[nodiscard]] auto State() const noexcept
            -> const std::shared_ptr<LogState>&
        {
            return State_;
        }

    private:
        /**
         * @brief 根据阶段与失败类别选择有界事件名称。
         * @param Stage 识别或认证阶段名。
         * @param Code 本次故障码。
         * @param Carrier 是否为载体提交失败。
         * @return 固定分类事件或由阶段名生成的有界事件名称；截断状态保存在返回值中。
         */
        [[nodiscard]] static auto FailureEvent(const std::string_view Stage, const Prism::Fault::Code Code,
            const bool Carrier) noexcept
            -> Prism::Text::FixedText<128U>;

        /**
         * @brief 在启用跟踪级别时提交识别细节。
         * @param Result 调用期间借用的识别结果。
         * @param Protocol 调用期间借用的协议名。
         */
        auto WriteRecognitionDetails(const Prism::Recognition::RecognizeResult& Result,
            const std::string_view Protocol) noexcept
            -> void;

        /**
         * @brief 根据可用原因和原生错误提交识别失败日志。
         * @param Request 调用期间借用的日志上下文和文本。
         */
        static auto WriteRecognitionFailure(const RecognitionFailureRequest Request) noexcept
            -> void;

        /** @brief 可选的共享会话日志状态。 */
        std::shared_ptr<LogState> State_;
        /** @brief 可选的共享识别 profile。 */
        Prism::Recognition::SharedProfile Profile_;
    };
} // namespace Prism::Runtime::SessionSupport
