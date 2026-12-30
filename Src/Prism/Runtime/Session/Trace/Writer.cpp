/**
 * @file Writer.cpp
 * @brief 会话识别与认证日志实现。
 */
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Text/Hex.hpp>
#include <Prism/Network/HostText.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <Prism/Runtime/Session/Trace/Logging.hpp>
#include <Prism/Runtime/Session/Trace/Writer.hpp>

#include <openssl/ssl.h>

#include <cstddef>
#include <string_view>

namespace Prism::Runtime::SessionSupport
{
    auto RecordCarrierMetadata(Prism::Diagnose::LogContext& Trace,
        const Prism::Recognition::CarrierMetadata& Metadata) noexcept
        -> void
    {
        if (!Metadata.Carrier.empty())
        {
            const auto Carrier = Prism::Text::PascalCaseValue(Metadata.Carrier);
            Trace = Trace.With(Prism::Diagnose::Fields::Carrier, Carrier.View());
        }
        if (!Metadata.Sni.empty())
        {
            Trace = Trace.With(Prism::Diagnose::Fields::Sni, Metadata.Sni);
        }
        if (!Metadata.Alpn.empty())
        {
            Trace = Trace.With(Prism::Diagnose::Fields::Alpn, Metadata.Alpn);
        }
        if (!Metadata.TlsVersion.empty())
        {
            Trace = Trace.With(Prism::Diagnose::Fields::TlsVersion, Metadata.TlsVersion);
        }
    }

    auto RecordClientHello(Prism::Diagnose::LogContext& Trace,
        const Prism::Recognition::ClientHelloFeatures& Features) noexcept
        -> void
    {
        Trace = Trace.With(Prism::Diagnose::Fields::Carrier, std::string_view{"Native"});
        if (!Features.ServerName.empty())
        {
            Trace = Trace.With(Prism::Diagnose::Fields::Sni, std::string_view(Features.ServerName));
        }
    }

    auto RecordTlsNegotiation(Prism::Diagnose::LogContext& Trace,
        const Prism::SharedIoTransport& Transport) noexcept
        -> void
    {
        if (!Transport)
        {
            return;
        }
        auto* Encrypted = dynamic_cast<Prism::Transport::Encrypted*>(Transport.get());
        if (!Encrypted)
        {
            return;
        }
        auto* Ssl = Encrypted->Stream().native_handle();
        if (!Ssl)
        {
            return;
        }
        if (const auto* Version = SSL_get_version(Ssl))
        {
            Trace = Trace.With(Prism::Diagnose::Fields::TlsVersion, std::string_view(Version));
        }
        const unsigned char* Alpn = nullptr;
        unsigned int Length = 0U;
        SSL_get0_alpn_selected(Ssl, &Alpn, &Length);
        if (Alpn && Length != 0U)
        {
            const auto Value = std::string_view(reinterpret_cast<const char*>(Alpn), Length);
            Trace = Trace.With(Prism::Diagnose::Fields::Alpn, Value);
        }
    }

    auto SanitizeCandidateName(const std::string_view Value) noexcept
        -> Prism::Text::FixedText<64U>
    {
        Prism::Text::FixedText<64U> Result;
        for (const auto Character : Value)
        {
            const auto Byte = static_cast<unsigned char>(Character);
            if (Byte >= 0x21U && Byte <= 0x7EU && Character != '=' && Character != '[' && Character != ']' &&
                Character != ';')
            {
                Result.PushBack(Character);
            }
            else
            {
                Result.PushBack('_');
            }
        }
        if (Result.Empty())
        {
            Result.Append("none");
        }
        return Result;
    }

    auto FormatFirstByte(const Prism::Recognition::RecognizeResult& Result) noexcept
        -> Prism::Text::FixedText<8U>
    {
        Prism::Text::FixedText<8U> Value;
        unsigned int Byte = 0U;
        if (Result.HasFirstByte)
        {
            Byte = std::to_integer<unsigned int>(Result.FirstByte);
        }
        else if (!Result.preread.empty())
        {
            Byte = std::to_integer<unsigned int>(Result.preread.front());
        }
        else
        {
            Value.Append("None");
            return Value;
        }
        Value.Append("0x");
        Value.PushBack(Prism::Text::HexUpperDigits[(Byte >> 4U) & 0x0FU]);
        Value.PushBack(Prism::Text::HexUpperDigits[Byte & 0x0FU]);
        return Value;
    }

    /**
     * @brief 选择适合写入日志的账户标识。
     * @param Plane 提供展示名、账户租约和数字账户 ID。
     * @return 有界账户文本，可能为空。
     */
    [[nodiscard]] static auto UserLogValue(const Prism::Contract::ProtocolDataPlane& Plane) noexcept
        -> Prism::Text::FixedText<64U>
    {
        Prism::Text::FixedText<64U> Result;
        if (!Plane.DisplayIdentity.empty())
        {
            Result.Append(Plane.DisplayIdentity);
        }
        else if (Plane.AccountLease && !Plane.AccountLease.DisplayIdentity().empty())
        {
            Result.Append(Plane.AccountLease.DisplayIdentity());
        }
        else if (Plane.AccountLease && !Plane.AccountLease.Identity().empty())
        {
            Result.Append(Plane.AccountLease.Identity());
        }
        else if (Plane.AccountId)
        {
            Result.AppendNumber(Plane.AccountId.Value());
        }
        return Result;
    }

    /**
     * @brief 将协议枚举映射为简洁展示名称。
     * @param Protocol 已识别的协议类型。
     * @return 静态展示名称，未知协议返回空视图。
     */
    [[nodiscard]] static auto ProtocolDisplayName(const Prism::Contract::ProtocolType Protocol) noexcept
        -> std::string_view
    {
        using Prism::Contract::ProtocolType;
        switch (Protocol)
        {
        case ProtocolType::Http:
            return "Http";
        case ProtocolType::Socks5:
            return "Socks5";
        case ProtocolType::Trojan:
            return "Trojan";
        case ProtocolType::Vless:
            return "Vless";
        case ProtocolType::Shadowsocks:
            return "SS2022";
        case ProtocolType::Vmess:
            return "Vmess";
        case ProtocolType::Hysteria2:
            return "Hysteria2";
        case ProtocolType::Tuic:
            return "Tuic";
        case ProtocolType::Tls:
            return "Tls";
        case ProtocolType::AnyTls:
            return "AnyTls";
        case ProtocolType::TrustTunnel:
            return "TrustTunnel";
        case ProtocolType::Unknown:
            return {};
        }
        return {};
    }

    /**
     * @brief 归一化承载载体分段名称。
     * @param Token 单个载体分段文本。
     * @param Protocol 已识别的协议类型。
     * @return 简洁载体名，跳过冗余或原始载体时返回空。
     */
    [[nodiscard]] static auto NormalizeCarrierToken(const std::string_view Token,
        const Prism::Contract::ProtocolType Protocol) noexcept
        -> Prism::Text::FixedText<24U>
    {
        if (Token.empty() || Token == "raw" || Token == "tcp")
        {
            return {};
        }
        if (Token == "native" || Token == "tls")
        {
            using Prism::Contract::ProtocolType;
            if (Protocol == ProtocolType::Tls || Protocol == ProtocolType::AnyTls ||
                Protocol == ProtocolType::TrustTunnel || Protocol == ProtocolType::Hysteria2 ||
                Protocol == ProtocolType::Tuic)
            {
                return {};
            }
            return Prism::Text::FixedText<24U>("Tls");
        }
        if (Token == "websocket" || Token == "ws")
        {
            return Prism::Text::FixedText<24U>("Ws");
        }
        if (Token == "shadowtls")
        {
            return Prism::Text::FixedText<24U>("ShadowTls");
        }
        if (Token == "restls")
        {
            return Prism::Text::FixedText<24U>("Restls");
        }
        if (Token == "reality")
        {
            return Prism::Text::FixedText<24U>("Reality");
        }
        if (Token == "grpc")
        {
            return Prism::Text::FixedText<24U>("Grpc");
        }
        if (Token == "httpupgrade")
        {
            return Prism::Text::FixedText<24U>("HttpUpgrade");
        }
        if (Token == "xhttp")
        {
            return Prism::Text::FixedText<24U>("Xhttp");
        }
        if (Token == "http2" || Token == "h2")
        {
            return Prism::Text::FixedText<24U>("H2");
        }
        const auto Normalized = Prism::Text::PascalCaseValue(Token);
        return Prism::Text::FixedText<24U>(Normalized.View());
    }

    /**
     * @brief 组合协议与承载载体为紧凑展示标签。
     * @param Protocol 已识别的协议类型。
     * @param Carrier 可选的承载载体文本，支持 '+' 分段。
     * @return 类似 "Trojan+Tls" 或 "SS2022+ShadowTls" 的有界标签。
     */
    [[nodiscard]] static auto FormatProtocolLabel(const Prism::Contract::ProtocolType Protocol,
        const std::string_view Carrier) noexcept
        -> Prism::Text::FixedText<48U>
    {
        Prism::Text::FixedText<48U> Label;
        const auto Name = ProtocolDisplayName(Protocol);
        if (!Name.empty())
        {
            Label.Append(Name);
        }
        std::size_t Position = 0U;
        while (Position < Carrier.size())
        {
            const auto Separator = Carrier.find('+', Position);
            auto Length = Carrier.size() - Position;
            if (Separator != std::string_view::npos)
            {
                Length = Separator - Position;
            }
            const auto Segment = NormalizeCarrierToken(Carrier.substr(Position, Length), Protocol);
            if (!Segment.Empty())
            {
                if (!Label.Empty())
                {
                    Label.PushBack('+');
                }
                Label.Append(Segment.View());
            }
            if (Separator == std::string_view::npos)
            {
                break;
            }
            Position = Separator + 1U;
        }
        return Label;
    }

    auto LogWriter::WriteRecognition(const RecognitionLogRequest Request) noexcept
        -> void
    {
        if (!State_)
        {
            return;
        }
        const auto& Result = Request.Result;
        auto ProtocolLabel = FormatProtocolLabel(Result.detected, Result.Carrier.Carrier);
        if (ProtocolLabel.Empty() && !Request.ProtocolOverride.empty())
        {
            const auto Fallback = Prism::Text::PascalCaseValue(Request.ProtocolOverride);
            ProtocolLabel = Prism::Text::FixedText<48U>(Fallback.View());
        }
        if (!ProtocolLabel.Empty())
        {
            State_->SetProtocolIfEmpty(ProtocolLabel.View());
        }
        const bool RecognitionStage = Request.Stage == "recognition";
        auto FaultCode = Request.FaultCode;
        if (RecognitionStage && Result.FaultCode != Prism::Fault::Code::Success)
        {
            FaultCode = Result.FaultCode;
        }
        const bool TransportFailure = RecognitionStage && !Result.Carrier.Carrier.empty() &&
            Prism::Fault::Failed(FaultCode) && FaultCode != Prism::Fault::Code::Canceled;
        const bool Accepted = RecognitionStage && Result.success && FaultCode == Prism::Fault::Code::Success;
        auto Stage = Request.Stage;
        if (TransportFailure)
        {
            Stage = "CarrierCommit";
        }
        auto Level = Request.Level;
        if (RecognitionStage && !Accepted && FaultCode != Prism::Fault::Code::Canceled)
        {
            Level = Prism::Diagnose::LogLevel::Warn;
        }
        if (Accepted)
        {
            if (!Prism::Diagnose::IsContextEnabled(State_->Trace, Prism::Diagnose::LogLevel::Debug) &&
                !Prism::Diagnose::IsContextEnabled(State_->Trace, Prism::Diagnose::LogLevel::Trace))
            {
                return;
            }
        }
        else if (!Prism::Diagnose::IsContextEnabled(State_->Trace, Level))
        {
            return;
        }
        auto ProtocolValue = Prism::Contract::ToStringView(Result.detected);
        if (Result.detected == Prism::Contract::ProtocolType::Unknown && !Request.ProtocolOverride.empty())
        {
            ProtocolValue = Request.ProtocolOverride;
        }
        const auto Protocol = Prism::Text::PascalCaseValue(ProtocolValue);
        RecordCarrierMetadata(State_->Trace, Result.Carrier);
        if (Accepted)
        {
            const auto Sanitized = SanitizeCandidateName(Result.CandidateName);
            const auto Candidate = Prism::Text::PascalCaseValue(Sanitized.View());
            (void)Prism::Diagnose::Debug(State_->Trace,
                "RecognitionAccepted Candidate={} CandidateTruncated={}", Candidate, Sanitized.Truncated());
            WriteRecognitionDetails(Result, Protocol.View());
            return;
        }
        if (RecognitionStage)
        {
            WriteRecognitionDetails(Result, Protocol.View());
        }
        const auto Fault = Prism::Text::PascalCaseValue(Prism::Fault::Describe(FaultCode));
        if (Request.Stage == "auth")
        {
            Stage = "Authentication";
        }
        const auto PascalStage = Prism::Text::PascalCaseValue(Stage);
        Prism::Text::FixedText<128U> Error;
        if (Request.NativeError)
        {
            Error = FormatErrorCode(Request.NativeError);
        }
        else if (Result.NativeError)
        {
            Error = FormatErrorCode(Result.NativeError);
        }
        else if (!TransportFailure && Result.Error)
        {
            Error = FormatErrorCode(Result.Error);
        }
        Prism::Text::FixedText<128U> Reason;
        const bool Denied = FaultCode == Prism::Fault::Code::Forbidden;
        if (Denied && Request.Stage == "dial")
        {
            Reason.Append("OutboundPolicyDenied");
        }
        else if (Denied && TransportFailure &&
            (Result.Carrier.Carrier == "shadowtls" || Result.Carrier.Carrier == "restls"))
        {
            Reason = Prism::Text::PascalCaseValue(Result.Carrier.Carrier);
            Reason.Append("OutboundPolicyDenied");
        }
        else if (TransportFailure)
        {
            Reason = Prism::Text::PascalCaseValue(ClassifyCarrierFailure(FaultCode, Result.NativeError));
        }
        auto Context = State_->Trace.With(Prism::Diagnose::Fields::Stage, PascalStage.View())
                           .With(Prism::Diagnose::Fields::FaultCode, Fault.View());
        auto Status = Fault.View();
        if (!Reason.Empty())
        {
            Status = Reason.View();
        }
        Context = Context.With(Prism::Diagnose::Fields::Status, Status);
        if (!Error.Empty())
        {
            Context = Context.With(Prism::Diagnose::Fields::NativeError, Error.View());
        }
        const auto Event = FailureEvent(Request.Stage, FaultCode, TransportFailure);
        WriteRecognitionFailure({LogTarget{Level, Context}, Event.View(), Protocol.View(), Fault.View(),
            Reason.View(), Error.View(), Error.Truncated()});
    }

    auto LogWriter::WriteAuthenticationInfo(const Prism::Contract::ProtocolDataPlane& Plane,
        const std::string_view Peer, const std::string_view Carrier) noexcept
        -> void
    {
        if (!State_)
        {
            return;
        }
        const auto User = UserLogValue(Plane);
        const auto Protocol = FormatProtocolLabel(Plane.Protocol, Carrier);
        State_->UpdateSummary({User.View(), Protocol.View(), Peer, {}});
        if (!Prism::Diagnose::IsContextEnabled(State_->Trace, Prism::Diagnose::LogLevel::Debug))
        {
            return;
        }
        auto Name = User.View();
        if (Name.empty())
        {
            Name = "-";
        }
        auto Source = Peer;
        if (Source.empty())
        {
            Source = "-";
        }
        (void)Prism::Diagnose::Debug(State_->Trace,
            "AuthenticationSucceeded SourceIp={} User={} UserTruncated={}", Source, Name, User.Truncated());
    }

    auto LogWriter::WriteRequestInfo(const Prism::Contract::ProtocolDataPlane& Plane,
        const std::string_view Peer, const std::string_view Carrier) noexcept
        -> void
    {
        if (!State_)
        {
            return;
        }
        Prism::Text::FixedText<280U> TargetText;
        if (Plane.IsMux())
        {
            TargetText.Append("Mux");
        }
        else if (!Plane.Target.Host.Empty() && Plane.Target.Port != 0U)
        {
            const auto Literal = Prism::Network::IpAddress(Plane.Target.Host);
            if (Plane.IsDatagram() && Literal && Literal->is_unspecified())
            {
                TargetText.Append("Udp");
            }
            else
            {
                const auto Host = Prism::Network::ToText(Plane.Target.Host);
                const auto HostView = Host.View();
                if (HostView.find(':') != std::string_view::npos)
                {
                    TargetText.PushBack('[');
                    TargetText.Append(HostView);
                    TargetText.PushBack(']');
                }
                else
                {
                    TargetText.Append(HostView);
                }
                TargetText.PushBack(':');
                TargetText.AppendNumber(Plane.Target.Port);
            }
        }
        else if (Plane.IsDatagram())
        {
            TargetText.Append("Udp");
        }
        else
        {
            return;
        }
        const auto User = UserLogValue(Plane);
        const auto Protocol = FormatProtocolLabel(Plane.Protocol, Carrier);
        State_->UpdateSummary({User.View(), Protocol.View(), Peer, TargetText.View()});
        if (!Prism::Diagnose::IsContextEnabled(State_->Trace, Prism::Diagnose::LogLevel::Info))
        {
            return;
        }
        auto UserView = User.View();
        if (UserView.empty())
        {
            UserView = "-";
        }
        auto ProtocolView = Protocol.View();
        if (ProtocolView.empty())
        {
            ProtocolView = "-";
        }
        auto SourceView = Peer;
        if (SourceView.empty())
        {
            SourceView = "-";
        }
        (void)Prism::Diagnose::Info(State_->Trace, "{{{}}} [{}] ({{{}}} -> {{{}}})", UserView, ProtocolView,
            SourceView, TargetText);
    }

    auto LogWriter::FailureEvent(const std::string_view Stage, const Prism::Fault::Code Code,
        const bool Carrier) noexcept
        -> Prism::Text::FixedText<128U>
    {
        if (Carrier)
        {
            return Prism::Text::FixedText<128U>("CarrierCommitFailed");
        }
        if (Stage == "recognition")
        {
            if (Code == Prism::Fault::Code::Canceled)
            {
                return Prism::Text::FixedText<128U>("RecognitionCanceled");
            }
            return Prism::Text::FixedText<128U>("RecognitionFailed");
        }
        if (Stage == "auth")
        {
            return Prism::Text::FixedText<128U>("AuthenticationFailed");
        }
        auto Result = Prism::Text::PascalCaseValue(Stage);
        Result.Append("Failed");
        return Result;
    }

    auto LogWriter::WriteRecognitionDetails(const Prism::Recognition::RecognizeResult& Result,
        const std::string_view Protocol) noexcept
        -> void
    {
        if (!State_ || !Prism::Diagnose::IsContextEnabled(State_->Trace, Prism::Diagnose::LogLevel::Trace))
        {
            return;
        }
        std::string_view ModeValue{"legacy"};
        if (Profile_)
        {
            ModeValue = Prism::Recognition::ToStringView(Profile_->Mode());
        }
        const auto Mode = Prism::Text::PascalCaseValue(ModeValue);
        auto ProbeBytes = Result.ProbeBytes;
        if (ProbeBytes == 0U)
        {
            ProbeBytes = Result.preread.size();
        }
        const auto Byte = FormatFirstByte(Result);
        (void)WriteLog(LogTarget{Prism::Diagnose::LogLevel::Trace, State_->Trace},
            "RecognitionDetails Protocol={} Mode={} ProbeBytes={} FirstByte={} CryptoTrials={} Status={} "
            "CandidateId={}",
            Protocol, Mode, ProbeBytes, Byte, Result.CryptoTrials,
            Prism::Recognition::ToStringView(Result.Status), Result.Candidate);
    }

    auto LogWriter::WriteRecognitionFailure(const RecognitionFailureRequest Request) noexcept
        -> void
    {
        const auto Target = Request.Target;
        if (!Request.Reason.empty() && !Request.Error.empty())
        {
            (void)WriteLog(Target, "{} Protocol={} FaultCode={} Reason={} Error={} ErrorTruncated={}",
                Request.Event, Request.Protocol, Request.FaultCode, Request.Reason, Request.Error,
                Request.ErrorTruncated);
        }
        else if (!Request.Reason.empty())
        {
            (void)WriteLog(Target, "{} Protocol={} FaultCode={} Reason={}", Request.Event, Request.Protocol,
                Request.FaultCode, Request.Reason);
        }
        else if (!Request.Error.empty())
        {
            (void)WriteLog(Target, "{} Protocol={} FaultCode={} Error={} ErrorTruncated={}", Request.Event,
                Request.Protocol, Request.FaultCode, Request.Error, Request.ErrorTruncated);
        }
        else
        {
            (void)WriteLog(Target, "{} Protocol={} FaultCode={}", Request.Event, Request.Protocol,
                Request.FaultCode);
        }
    }
} // namespace Prism::Runtime::SessionSupport
