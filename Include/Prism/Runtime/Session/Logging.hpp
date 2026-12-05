/** @file Logging.hpp
 * @brief 会话观察使用的无分配文本与 metadata helper。
 */
#pragma once
#include <Prism/Runtime/Session/LogState.hpp>
#include <Prism/Runtime/Recognition/Pipeline.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Foundation/Utility/Text/FixedText.hpp>
#include <boost/asio/ssl/error.hpp>
#include <openssl/err.h>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Prism::Recognition
{
    struct ClientHelloFeatures;
}

namespace Prism::Runtime::SessionSupport
{
    /**
     * @brief 从稳定错误事实分类，不在请求线程创建 Native message 字符串。
     * @tparam NativeCode Boost 或标准库原生错误码类型。
     * @param Code 领域错误码。
     * @param NativeError 用于识别 Boost SSL 原因的原生错误码。
     * @return 指向静态文本的分类名称；未识别的非 SSL 原因归为 carrier_commit_failed。
     */
    template <typename NativeCode>
        requires(std::is_same_v<NativeCode, boost::system::error_code> ||
                 std::is_same_v<NativeCode, std::error_code>)
    [[nodiscard]] inline auto ClassifyCarrierFailure(const Prism::Fault::Code Code,
                                                     const NativeCode& NativeError) noexcept
        -> std::string_view
    {
        if (Code == Prism::Fault::Code::Timeout)
        {
            return "tls_handshake_timeout";
        }
        if (Code == Prism::Fault::Code::Canceled)
        {
            return "cancelled";
        }
        if (Code == Prism::Fault::Code::Verifyfail || Code == Prism::Fault::Code::Certfail)
        {
            return "certificate_error";
        }
        if (Code == Prism::Fault::Code::AuthFailed)
        {
            return "carrier_auth_failed";
        }
        if (Code == Prism::Fault::Code::NotSupported)
        {
            return "wire_unavailable";
        }
        if (Code == Prism::Fault::Code::TlsHsfail)
        {
            return "tls_alert";
        }
        if constexpr (std::is_same_v<NativeCode, boost::system::error_code>)
        {
            if (&NativeError.category() != &boost::asio::error::get_ssl_category())
            {
                return "carrier_commit_failed";
            }
        }
        else
        {
            // 正式 TLS producer 已把 SSL/验证失败映射到上述领域码；Native 只保留原生原因。
            // 不在观察热路径再创建 Boost→std category adapter 或猜测分类。
            return "carrier_commit_failed";
        }
        if (const auto* Text = ERR_reason_error_string(static_cast<unsigned long>(NativeError.value())))
        {
            const std::string_view Reason(Text);
            if (Reason.find("certificate") != Reason.npos || Reason.find("CERTIFICATE") != Reason.npos ||
                Reason.find("unknown ca") != Reason.npos || Reason.find("UNKNOWN_CA") != Reason.npos)
            {
                return "certificate_error";
            }
        }
        return "tls_alert";
    }

    /**
     * @brief 按领域码和原生错误分类 TLS 载体失败。
     * @param Result 同步借用的 TLS 操作结果。
     * @return 指向静态文本的载体失败分类名称。
     */
    [[nodiscard]] inline auto
    ClassifyNativeTlsFailure(const Prism::Transport::NativeTlsResult& Result) noexcept
        -> std::string_view
    {
        return ClassifyCarrierFailure(Result.Failure.Code, Result.Failure.Native);
    }

    /**
     * @brief 按固定 owner 保存最后一份 carrier metadata，更新不保留旧文本历史。
     * @param[in,out] Trace 接收非空载体名称、SNI、ALPN 和 TLS 版本的上下文。
     * @param Metadata 同步借用的载体元数据。
     */
    auto RecordCarrierMetadata(Prism::Diagnose::LogContext& Trace,
                               const Prism::Recognition::CarrierMetadata& Metadata) noexcept
        -> void;

    /**
     * @brief 将 Native 载体和非空 SNI 写入观察上下文。
     * @param[in,out] Trace 接收字段的上下文。
     * @param Features 同步借用的 ClientHello 特征。
     */
    auto RecordClientHello(Prism::Diagnose::LogContext& Trace,
                           const Prism::Recognition::ClientHelloFeatures& Features) noexcept
        -> void;

    /**
     * @brief 从加密载体读取协商的 TLS 版本与 ALPN。
     * @param[in,out] Trace 接收可用字段的上下文。
     * @param Transport 同步借用的载体；为空或非加密载体时不更新。
     */
    auto RecordTlsNegotiation(Prism::Diagnose::LogContext& Trace,
                              const Prism::SharedIoCarrier& Transport) noexcept
        -> void;

    /**
     * @brief 限制候选名称的日志字符并生成有界文本。
     * @param Value 同步借用的候选名称。
     * @return 不允许的字节替换为下划线；空结果为 none，超出容量的状态保存在返回值中。
     */
    [[nodiscard]] auto SanitizeCandidateName(const std::string_view Value) noexcept
        -> Prism::Text::FixedText<64U>;

    /**
     * @brief 保留 category/value，避免系统错误描述的动态分配。
     * @tparam ErrorCode 提供错误类别和数值的错误码类型。
     * @param Error 待格式化的错误码。
     * @return 有界文本；无错误时为 None，否则为类别与数值。
     */
    template <typename ErrorCode>
    [[nodiscard]] auto FormatErrorCode(const ErrorCode& Error) noexcept
        -> Prism::Text::FixedText<128U>
    {
        Prism::Text::FixedText<128U> Result;
        if (!Error)
        {
            Result.Append("None");
            return Result;
        }
        const auto Category = Prism::Text::PascalCaseValue(Error.category().name());
        Result.Append(Category.View());
        Result.PushBack(':');
        Result.AppendNumber(Error.value());
        return Result;
    }

    /**
     * @brief 格式化识别预读的首字节。
     * @param Result 同步借用的识别结果。
     * @return 首字节的大写十六进制文本；没有预读字节时为 None。
     */
    [[nodiscard]] auto FormatFirstByte(const Prism::Recognition::RecognizeResult& Result) noexcept
        -> Prism::Text::FixedText<8U>;
}
