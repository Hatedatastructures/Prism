/**
 * @file Admission.cpp
 * @brief 完成 Native TLS 握手后的 SNI 路由绑定。
 */
#include <Prism/Runtime/Session/RecognitionAdmission.hpp>

#include <Prism/Contract/Ingress/StreamFactory.hpp>
#include <Prism/Net/HostText.hpp>
#include <Prism/Runtime/Recognition/RawIngressProbe.hpp>
#include <Prism/Runtime/Recognition/Recognition.hpp>
#include <Prism/Runtime/Session/CarrierInstallation.hpp>
#include <Prism/Runtime/Session/ClosePolicy.hpp>
#include <Prism/Runtime/Session/RecognitionLogging.hpp>
#include <Prism/Runtime/Session/Logging.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>
#include <Prism/Transport/NativeTls.hpp>

#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Runtime::Detail
{
    auto ResolveNegotiatedTlsRoute(const Prism::Recognition::Profile* Profile,
        const Prism::Recognition::CarrierMetadata& Carrier)
        -> std::expected<std::optional<Prism::Recognition::CandidateHandle>, Prism::Fault::Failure>
    {
        namespace Core = Prism::Recognition;
        if (Carrier.EchAccepted && !Carrier.NativeTlsEstablished)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        if (!Carrier.NativeTlsEstablished || !Profile || !Profile->HasRoutes() ||
            (Carrier.Sni.empty() && !Carrier.EchAccepted))
            return std::optional<Core::CandidateHandle>{};
        const auto Route = Profile->LookupRoute(Carrier.Sni);
        if (!Route)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        auto Candidate = Profile->FindCandidate(*Route);
        if (!Candidate.IsValid() || Candidate.Kind() != Core::CandidateKind::TlsCarrier ||
            Candidate.Scheme() != Carrier.Carrier)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        return std::optional<Core::CandidateHandle>{std::move(Candidate)};
    }
}

namespace Prism::Runtime
{
    namespace
    {
        auto ReportRecognitionCloseFailure(
            const std::shared_ptr<ActiveTransports>& Active,
            SessionSupport::SessionLogWriter& Logger,
            const SessionSupport::RecognitionLogRequest& Request) noexcept -> void
        {
            const auto Closed = SessionClosePolicy::CloseActive(Active);
            if (Closed) return;
            auto Failure = Request;
            Failure.FaultCode = Closed.error().Code;
            Logger.WriteRecognition(Failure);
        }
    }

    auto SessionRecognitionAdmission::Run(SessionRunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Run.Control || !Run.Active || !Run.LogState)
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        if (!Run.Services || !Run.Services->Bytes)
        {
            const auto Closed = SessionClosePolicy::CloseActive(Run.Active);
            if (!Closed) co_return Closed.error();
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        }
        const auto CarrierError = co_await ProbeCarrier(Run);
        if (CarrierError.Failed()) co_return CarrierError;
        const auto HasRecognition = static_cast<bool>(Run.Profile);
        if (HasRecognition && Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RecognitionStarted);
        }
        const auto RecognitionError = co_await Recognize(Run);
        if (HasRecognition && Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RecognitionCompleted,
                RecognitionError.Code);
        }
        if (RecognitionError.Failed()) co_return RecognitionError;
        auto Factory = ResolveFactory(Run);
        if (!Factory) co_return Factory.error();
        co_return co_await Accept(Run, std::move(*Factory));
    }

    auto SessionRecognitionAdmission::ProbeCarrier(SessionRunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Run.Services->NativeTls &&
            (!Run.Profile || !Run.Profile->HasTlsCandidate()))
        {
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::CarrierProbeStarted);
            }
            Run.LogState->MarkStage("CarrierProbe");
            const auto HandshakeDeadline = std::chrono::steady_clock::now() +
                                           Run.Services->HandshakeTimeout;
            auto ProbeResult = co_await Prism::Recognition::RawIngressProbe::Run(
                Prism::Recognition::RawIngressProbeRequest{
                    Run.Inbound, Run.Services->HandshakeTimeout, Run.Services->Bytes});
            if (Prism::Fault::Failed(ProbeResult.Code) || !ProbeResult.Transport)
            {
                const auto FailureCode = ProbeResult.Code == Prism::Fault::Code::Success
                    ? Prism::Fault::Code::ProtocolError
                    : ProbeResult.Code;
                const auto Outcome = FailureCode == Prism::Fault::Code::Timeout
                    ? std::string_view{"client_hello_timeout"}
                    : FailureCode == Prism::Fault::Code::Canceled
                        ? std::string_view{"cancelled"}
                        : std::string_view{"carrier_no_match"};
                const auto NativeErrorText = ProbeResult.NativeError
                    ? ProbeResult.NativeError.message()
                    : std::string{};
                const auto FaultText = Prism::Diagnose::PascalCaseToken(
                    Prism::Fault::Describe(FailureCode));
                const auto OutcomeText = Prism::Diagnose::PascalCaseToken(Outcome);
                if (NativeErrorText.empty())
                {
                    (void)SessionSupport::SessionLogWriter::WriteLog(
                        SessionSupport::LogTarget{
                            Prism::Diagnose::LogLevel::Warn, Run.LogState->Trace},
                        "CarrierProbeFailed Outcome={} FaultCode={}", OutcomeText, FaultText);
                }
                else
                {
                    (void)SessionSupport::SessionLogWriter::WriteLog(
                        SessionSupport::LogTarget{
                            Prism::Diagnose::LogLevel::Warn, Run.LogState->Trace},
                        "CarrierProbeFailed Outcome={} FaultCode={} Error={}",
                        OutcomeText, FaultText, NativeErrorText);
                }
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::CarrierProbeCompleted, FailureCode);
                }
                co_return Prism::Fault::Failure{FailureCode, ProbeResult.NativeError};
            }

            Run.Inbound = std::move(ProbeResult.Transport);
            if (const auto Stored = SessionCarrierInstallation::Inbound(*Run.Active, Run.Inbound);
                !Stored)
            {
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::CarrierProbeCompleted,
                        Stored.error().Code);
                }
                co_return Stored.error();
            }
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::CarrierProbeCompleted,
                    Prism::Fault::Code::Success);
            }
            if (ProbeResult.Kind != Prism::Recognition::RawIngressKind::Cleartext)
            {
                SessionSupport::RecordClientHello(Run.LogState->Trace,
                    ProbeResult.ClientHello);
                co_return co_await CommitNativeTls(Run, HandshakeDeadline);
            }
        }
        co_return Prism::Fault::Failure{};
    }

    auto SessionRecognitionAdmission::CommitNativeTls(
        SessionRunContext& Run,
        std::chrono::steady_clock::time_point HandshakeDeadline)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Run.LogState->MarkStage("CarrierCommit");
        auto TlsResult = co_await Prism::Transport::UpgradeNativeTls(
            Prism::Transport::NativeTlsRequest{
                std::move(Run.Inbound), Run.Services->NativeTls,
                HandshakeDeadline - std::chrono::steady_clock::now(), Run.Services->Bytes});
        if (Prism::Fault::Failed(TlsResult.Failure.Code) || !TlsResult.Transport ||
            !TlsResult.Attempted)
        {
            auto FailureCode = TlsResult.Failure.Code;
            if (FailureCode == Prism::Fault::Code::Success)
                FailureCode = Prism::Fault::Code::ProtocolError;
            const auto Outcome = SessionSupport::ClassifyNativeTlsFailure(TlsResult);
            const auto ErrorText = SessionSupport::FormatErrorCode(TlsResult.Failure.Native);
            const auto FaultText = Prism::Text::PascalCaseValue(Prism::Fault::Describe(FailureCode));
            const auto OutcomeText = Prism::Text::PascalCaseValue(Outcome);
            auto FailureContext = Run.LogState->Trace;
            FailureContext = FailureContext.With(Prism::Diagnose::Fields::Stage,
                std::string_view{"CarrierCommit"});
            FailureContext = FailureContext.With(Prism::Diagnose::Fields::Status, OutcomeText.View());
            FailureContext = FailureContext.With(Prism::Diagnose::Fields::FaultCode, FaultText.View());
            if (TlsResult.Failure.Native)
                FailureContext = FailureContext.With(Prism::Diagnose::Fields::NativeError, ErrorText.View());
            (void)SessionSupport::SessionLogWriter::WriteLog(
                SessionSupport::LogTarget{Prism::Diagnose::LogLevel::Warn, FailureContext},
                "CarrierCommitFailed Outcome={} FaultCode={} Error={}",
                OutcomeText, FaultText, ErrorText);
            co_return Prism::Fault::Failure{
                FailureCode, static_cast<std::error_code>(TlsResult.Failure.Native)};
        }
        Run.Inbound = std::move(TlsResult.Transport);
        if (const auto Stored = SessionCarrierInstallation::Inbound(*Run.Active, Run.Inbound);
            !Stored)
        {
            co_return Stored.error();
        }
        SessionSupport::RecordTlsNegotiation(Run.LogState->Trace, Run.Inbound);
        co_return Prism::Fault::Failure{};
    }

    auto SessionRecognitionAdmission::ApplyNegotiatedTlsRoute(SessionRunContext& Run) -> bool
    {
        auto Route = Detail::ResolveNegotiatedTlsRoute(
            Run.Profile.get(), Run.Recognition.Carrier);
        if (!Route)
        {
            return false;
        }
        if (!Route->has_value())
        {
            return true;
        }
        const auto& Candidate = **Route;
        Run.Recognition.Candidate = Candidate.Id();
        Run.Recognition.CandidateName = Candidate.Name();
        Run.Recognition.detected = Candidate.Protocol();
        return true;
    }

    auto SessionRecognitionAdmission::Recognize(SessionRunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Run.Profile)
        {
            Prism::Recognition::Pipeline Recognizer(
                Run.Profile, Run.Services->Bytes, Run.LogState->Trace);
            Prism::Recognition::RecognitionControl RecognitionControl;
            RecognitionControl.Cancelled = [Control = Run.Control]
            {
                return Control->IsCancelled();
            };
            RecognitionControl.Wait = [Cancellation = Run.Cancellation]()
                -> Net::awaitable<Prism::Recognition::RecognitionControlEvent>
            {
                co_await Cancellation->async_receive(Net::use_awaitable);
                co_return Prism::Recognition::RecognitionControlEvent::Cancelled;
            };
            const auto LogRequest = SessionSupport::RecognitionLogRequest{
                Prism::Diagnose::LogLevel::Warn, "close", Run.Recognition,
                Prism::Fault::Code::Success, Run.Context.ProtocolNameForLog};
            const auto ReportCloseFailure = [Active = Run.Active, LogState = Run.LogState,
                Profile = Run.Profile, LogRequest]()
            {
                SessionSupport::SessionLogWriter Logger{LogState, Profile};
                ReportRecognitionCloseFailure(Active, Logger, LogRequest);
            };
            RecognitionControl.CancelTransport = [ReportCloseFailure]
            {
                ReportCloseFailure();
            };
            RecognitionControl.WaitCancellationSafe = true;
            Prism::Recognition::ProbeBuffer Probe(
                Run.Profile ? Run.Profile->Budget().MaxProbeBytes
                    : Prism::Recognition::MaxTlsClientHelloBytes,
                Run.Services->Bytes);
            Run.Recognition = co_await Recognizer.Recognize(
                std::move(Run.Inbound), Probe, std::move(RecognitionControl));
            if (Run.Recognition.transport)
            {
                if (const auto Stored = SessionCarrierInstallation::Inbound(
                        *Run.Active, Run.Recognition.transport); !Stored)
                {
                    co_return Stored.error();
                }
            }
            if (Run.Recognition.Cancelled || Run.Control->IsCancelled())
            {
                Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                    Prism::Diagnose::LogLevel::Trace, "recognition", Run.Recognition,
                    Prism::Fault::Code::Canceled});
                co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
            if (Run.Profile)
            {
                auto Candidate = Run.Recognition.Candidate;
                if (Candidate == Prism::Recognition::InvalidCandidate)
                {
                    Candidate = Run.Profile->ConfiguredCandidate();
                }
                if (Candidate == Prism::Recognition::InvalidCandidate)
                {
                    if (Run.Profile->Mode() != Prism::Recognition::RecognitionMode::MixedTrial)
                    {
                        if (Run.Profile->CandidateCount() != 0U)
                        {
                            Candidate = Run.Profile->CandidateIdAt(0);
                        }
                    }
                }
                if (Candidate != Prism::Recognition::InvalidCandidate)
                {
                    if (Run.Recognition.CandidateName.empty())
                    {
                        Run.Recognition.CandidateName = Run.Profile->CandidateName(Candidate);
                    }
                    if (Run.Recognition.detected == Prism::Contract::ProtocolType::Unknown)
                    {
                        Run.Recognition.detected = Run.Profile->CandidateProtocol(Candidate);
                    }
                    if (Run.Profile->FindCandidate(Candidate).IsValid())
                    {
                        Run.Recognition.Candidate = Candidate;
                    }
                }
            }
            if (Run.Recognition.success && !ApplyNegotiatedTlsRoute(Run))
            {
                Run.Recognition.success = false;
                Run.Recognition.Status = Prism::Recognition::RecognitionStatus::NoMatch;
                Run.Recognition.Candidate = Prism::Recognition::InvalidCandidate;
                Run.Recognition.CandidateName.clear();
                Run.Recognition.FaultCode = Prism::Fault::Code::ProtocolError;
            }
            SessionSupport::RecordCarrierMetadata(Run.LogState->Trace, Run.Recognition.Carrier);
            if (Run.Recognition.success && !Run.Recognition.Carrier.Carrier.empty())
            {
                SessionSupport::RecordTlsNegotiation(Run.LogState->Trace,
                    Run.Recognition.transport);
            }
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                Run.Recognition.success ? Prism::Diagnose::LogLevel::Trace
                    : Prism::Diagnose::LogLevel::Warn,
                "recognition", Run.Recognition,
                Run.Recognition.success ? Prism::Fault::Code::Success
                    : Prism::Fault::Code::ProtocolError});
        }
        else
        {
            Run.Recognition.transport = std::move(Run.Inbound);
            Run.Recognition.success = true;
            Run.Recognition.Status = Prism::Recognition::RecognitionStatus::Accepted;
        }
        if (!Run.Recognition.success)
        {
            auto Failure = RecognitionFailure(Run.Recognition);
            co_return Failure;
        }
        co_return Prism::Fault::Failure{};
    }

    auto SessionRecognitionAdmission::ResolveFactory(SessionRunContext& Run)
        -> std::expected<std::shared_ptr<Prism::Contract::StreamFactory>, Prism::Fault::Failure>
    {
        std::shared_ptr<Prism::Contract::StreamFactory> Acceptor;
        if (Run.Profile)
        {
            if (!Run.Recognition.success ||
                Run.Recognition.Status != Prism::Recognition::RecognitionStatus::Accepted ||
                Run.Recognition.Candidate == Prism::Recognition::InvalidCandidate)
            {
                const auto FailureCode = Run.Recognition.FaultCode == Prism::Fault::Code::Success
                    ? Prism::Fault::Code::ProtocolError
                    : Run.Recognition.FaultCode;
                if (Run.Recognition.Carrier.Carrier.empty())
                {
                    Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                        Prism::Diagnose::LogLevel::Warn, "accept", Run.Recognition, FailureCode});
                }
                return std::unexpected(RecognitionFailure(Run.Recognition, FailureCode));
            }
            const auto& CandidateResolver = Run.ResolveCandidate;
            if (CandidateResolver)
            {
                Acceptor = CandidateResolver(Run.Recognition.Candidate);
            }
            if (!Acceptor)
            {
                Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                    Prism::Diagnose::LogLevel::Warn, "accept", Run.Recognition,
                    Prism::Fault::Code::ProtocolError});
                return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
            }
        }
        else
        {
            if (!Run.AcceptProtocol &&
                (!Run.Recognition.success ||
                 Run.Recognition.detected == Prism::Contract::ProtocolType::Unknown))
            {
                Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                    Prism::Diagnose::LogLevel::Warn, "accept", Run.Recognition,
                    Prism::Fault::Code::ProtocolError});
                return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
            }
            Acceptor = Run.AcceptProtocol;
        }
        return Acceptor;
    }

    auto SessionRecognitionAdmission::PublishSessionRegistration(SessionRunContext& Run)
        -> Prism::Fault::Failure
    {
        auto& Context = Run.Context;
        if (Run.Registration && *Run.Registration)
        {
            const auto Identity = Run.Control->CurrentIdentity();
            Prism::Runtime::SessionInfo Info;
            Info.Id = Run.Registration->Id();
            Info.AccountId = Context.DataPlane.AccountId;
            Info.AccountRuntime = Context.AccountLease().RuntimeIdentity();
            Info.identity = Context.DataPlane.Identity;
            Info.peer = Context.SourceIp;
            const auto Text = Prism::Network::ToText(Context.DataPlane.Target.Host);
            Info.Target = Text.View();
            if (Context.DataPlane.Target.Port != 0)
            {
                Info.Target += ":";
                Info.Target += std::to_string(Context.DataPlane.Target.Port);
            }
            Info.Protocol = static_cast<std::uint16_t>(Context.DataPlane.Protocol);
            Info.Worker = Identity.WorkerId;
            Info.Generation = Identity.Generation;
            if (!Run.Registration->Update(std::move(Info)))
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
        }
        return Prism::Fault::Failure{};
    }

    auto SessionRecognitionAdmission::Accept(
        SessionRunContext& Run,
        std::shared_ptr<Prism::Contract::StreamFactory> Acceptor)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto& Context = Run.Context;
        Context.SourceIp = Run.SourceIp;
        Context.DataPlane.Protocol = Run.Recognition.detected;
        Context.Inbound() = std::move(Run.Recognition.transport);
        Run.AuthenticationInfoLogged = false;
        Context.TaskIdentity = Run.Control->CurrentIdentity();
        Context.Control = Run.Control;
        if (const auto Stored = SessionCarrierInstallation::Inbound(*Run.Active, Context.Inbound());
            !Stored)
            co_return Stored.error();
        Context.Traffic = Run.Traffic;
        Context.Bytes = Run.Services->Bytes;
        if (Context.Bytes)
            Context.BufferSize = (std::min)(std::size_t{64U * 1024U}, Context.Bytes->BlockSize());
        Context.Dial = Run.Dial;
        Context.Pad = Run.Pad;
        if (Acceptor)
        {
            Context.ProtocolNameForLog = std::string(Acceptor->Name());
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptStarted);
            }
            auto Accepted = co_await Acceptor->Accept(
                Prism::Contract::StreamAcceptInput{
                    std::move(Context.Inbound()),
                    Prism::Contract::RequestMetadata{
                        Context.TaskIdentity, Context.SourceIp, Run.LogState->Trace},
                    Run.Services->Bytes,
                    Run.Services->GenerationUseState,
                    std::move(Run.Recognition.PreparedState)});
            if (!Accepted)
            {
                const auto Error = Accepted.error().Code;
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted, Error);
                }
                Run.Logger.WriteRecognition(
                    SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "accept",
                        Run.Recognition, Error, Context.ProtocolNameForLog, Accepted.error().Native});
                co_return Accepted.error();
            }
            Context.SetDataPlane(std::move(*Accepted));
            if (const auto* Stream = Context.DataPlane.Stream())
            {
                if (Stream->RelayReadLimit)
                    Context.BufferSize = (std::min)(Context.BufferSize, *Stream->RelayReadLimit);
            }
            const auto Installed =
                SessionCarrierInstallation::AcceptedDataPlane(*Run.Active, Context.DataPlane);
            if (!Installed)
            {
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted,
                        Installed.error().Code);
                }
                co_return Installed.error();
            }
            if (!Context.DataPlane.HasTransport())
            {
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted,
                        Prism::Fault::Code::IoError);
                }
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            if (Run.TraceWriter)
            {
                Run.TraceWriter->SetAccount(Context.AccountId());
                Run.TraceWriter->SetTaskIdentity(Context.TaskIdentity);
                Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted,
                    Prism::Fault::Code::Success);
            }
        }
        else
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        if (Context.ProtocolAuthenticated())
        {
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::AuthenticationConfirmed,
                    Prism::Fault::Code::Success);
            }
            Run.Logger.WriteAuthenticationInfo(Context);
            Run.AuthenticationInfoLogged = true;
        }
        const auto InnerProtocol = Context.DataPlane.Protocol;
        if (InnerProtocol != Prism::Contract::ProtocolType::Unknown &&
            InnerProtocol != Run.Recognition.detected)
        {
            Run.Recognition.detected = InnerProtocol;
            Run.Recognition.CandidateName = "protocol-" +
                std::string(Prism::Contract::ToStringView(InnerProtocol));
            if (!Run.Recognition.scheme.empty())
            {
                Run.Recognition.CandidateName += "+" + Run.Recognition.scheme;
            }
        }
        if (Run.Traffic && Context.DataPlane.Protocol != Prism::Contract::ProtocolType::Unknown)
        {
            const auto Identity = Run.Control->CurrentIdentity();
            Run.Traffic->Report(Prism::Foundation::TrafficEvent{
                .Generation = Identity.Generation, .Worker = Identity.WorkerId,
                .Session = Identity.SessionId, .Account = Context.DataPlane.AccountId,
                .Kind = Prism::Foundation::TrafficEventKind::ProtocolAssociated,
                .Protocol = static_cast<std::uint64_t>(Context.DataPlane.Protocol)});
        }
        const auto RegistrationError = PublishSessionRegistration(Run);
        if (RegistrationError.Failed()) co_return RegistrationError;
        Run.LogState->MarkStage("Accept");
        co_return Prism::Fault::Failure{};
    }

    auto SessionRecognitionAdmission::RecognitionFailure(
        const Prism::Recognition::RecognizeResult& Result,
        const Prism::Fault::Code Fallback) noexcept -> Prism::Fault::Failure
    {
        const auto Code = Result.FaultCode == Prism::Fault::Code::Success
            ? Fallback
            : Result.FaultCode;
        return {Code, static_cast<std::error_code>(Result.NativeError)};
    }
}
