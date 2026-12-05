/**
 * @file RecAdmit.cpp
 * @brief 完成 Native TLS 握手后的 SNI 路由绑定。
 */
#include <Prism/Runtime/Session/RecAdmit.hpp>

#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Net/HostText.hpp>
#include <Prism/Runtime/Recognition/RawProbe.hpp>
#include <Prism/Runtime/Recognition/Pipeline.hpp>
#include <Prism/Runtime/Session/IoInstall.hpp>
#include <Prism/Runtime/Session/CloseRule.hpp>
#include <Prism/Runtime/Session/LogWriter.hpp>
#include <Prism/Runtime/Session/Logging.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>
#include <Prism/Transport/NativeTls.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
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
                                   const Prism::Recognition::CarrierMetadata& Carrier,
                                   const Prism::Recognition::CandidateId Committed)
        -> std::expected<std::optional<Prism::Recognition::CandHandle>, Prism::Fault::Failure>
    {
        namespace Core = Prism::Recognition;
        if (Carrier.EchAccepted && !Carrier.NativeTlsEstablished)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        if (!Carrier.NativeTlsEstablished || !Profile || !Profile->HasRoutes() ||
            (Carrier.Sni.empty() && !Carrier.EchAccepted && !Carrier.EchOffered))
            return std::optional<Core::CandHandle>{};
        const auto Route = Profile->LookupRoute(Carrier.Sni);
        if (!Route)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        auto Candidate = Profile->FindCandidate(*Route);
        if (!Candidate.IsValid() || Candidate.Kind() != Core::CandidateKind::TlsCarrier ||
            Candidate.Scheme() != Carrier.Carrier)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        const auto CommittedCandidate = Profile->FindCandidate(Committed);
        if (!CommittedCandidate.IsValid() || CommittedCandidate.Kind() != Core::CandidateKind::TlsCarrier ||
            CommittedCandidate.Scheme() != Carrier.Carrier)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        if (Candidate.Id() != Committed &&
            (Candidate.CarrierId().empty() || Candidate.CarrierId() != CommittedCandidate.CarrierId()))
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        if (Profile->Mode() == Core::RecognitionMode::Configured && Candidate.Id() != Committed &&
            !Carrier.EchAccepted)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        return std::optional<Core::CandHandle>{std::move(Candidate)};
    }
}

namespace Prism::Runtime
{
    namespace
    {
        /**
         * @brief 请求关闭活动载体，并在请求失败时写入识别日志。
         * @param Active 同步借用的活动载体句柄；可为空。
         * @param Logger 同步借用的日志写入器。
         * @param Request 同步借用的基础日志字段；失败时复制并替换领域错误码。
         * @note 此处只提交关闭请求，不等待资源物理退休。
         */
        auto ReportRecognitionCloseFailure(const std::shared_ptr<ActTrans>& Active,
                                           SessionSupport::LogWriter& Logger,
                                           const SessionSupport::RecognitionLogRequest& Request) noexcept
            -> void
        {
            const auto Closed = CloseRule::CloseActive(Active);
            if (Closed)
                return;
            auto Failure = Request;
            Failure.FaultCode = Closed.error().Code;
            Logger.WriteRecognition(Failure);
        }

        /**
         * @brief 按识别结果写入对应级别的日志。
         * @param Run 保存识别结果与日志上下文的会话。
         */
        auto WriteRecognitionOutcome(RunContext& Run)
            -> void
        {
            auto LogLevel = Prism::Diagnose::LogLevel::Warn;
            auto LogCode = Prism::Fault::Code::ProtocolError;
            if (Run.Recognition.success)
            {
                LogLevel = Prism::Diagnose::LogLevel::Trace;
                LogCode = Prism::Fault::Code::Success;
            }
            Run.Logger.WriteRecognition(
                SessionSupport::RecognitionLogRequest{LogLevel, "recognition", Run.Recognition, LogCode});
        }

        /**
         * @brief 等待识别取消信号并区分会话中止。
         * @param Cancellation 须保持有效至等待结束的取消通道。
         * @return 取消信号到达时返回取消事件；协程中止时抛出 operation_aborted。
         */
        auto WaitRecognitionCancellation(std::shared_ptr<SessionCancellationChannel> Cancellation)
            -> Net::awaitable<Prism::Recognition::RecognitionControlEvent>
        {
            boost::system::error_code Error;
            co_await Cancellation->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            const auto State = co_await Net::this_coro::cancellation_state;
            if (Error && State.cancelled() != Net::cancellation_type::none)
            {
                throw boost::system::system_error(Net::error::operation_aborted);
            }
            co_return Prism::Recognition::RecognitionControlEvent::Cancelled;
        }
    }

    auto RecAdmit::Run(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Run.Control || !Run.Active || !Run.LogState)
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        if (!Run.Services || !Run.Services->Bytes)
        {
            const auto Closed = CloseRule::CloseActive(Run.Active);
            if (!Closed)
                co_return Closed.error();
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        }
        const auto CarrierError = co_await ProbeCarrier(Run);
        if (CarrierError.Failed())
            co_return CarrierError;
        const auto HasRecognition = static_cast<bool>(Run.Profile);
        if (HasRecognition && Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RecognitionStarted);
        }
        const auto RecognitionError = co_await Recognize(Run);
        if (HasRecognition && Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RecognitionCompleted, RecognitionError.Code);
        }
        if (RecognitionError.Failed())
            co_return RecognitionError;
        auto Factory = ResolveFactory(Run);
        if (!Factory)
            co_return Factory.error();
        co_return co_await Accept(Run, std::move(*Factory));
    }

    auto RecAdmit::ProbeCarrier(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Run.Services->NativeTls && (!Run.Profile || !Run.Profile->HasTlsCandidate()))
        {
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::CarrierProbeStarted);
            }
            const auto HandshakeDeadline = std::chrono::steady_clock::now() + Run.Services->HandshakeTimeout;
            auto ProbeResult =
                co_await Prism::Recognition::RawProbe::Run(Prism::Recognition::RawIngressProbeRequest{
                    Run.Inbound, Run.Services->HandshakeTimeout, Run.Services->Bytes});
            if (Prism::Fault::Failed(ProbeResult.Code) || !ProbeResult.Transport)
            {
                auto FailureCode = ProbeResult.Code;
                if (FailureCode == Prism::Fault::Code::Success)
                {
                    FailureCode = Prism::Fault::Code::ProtocolError;
                }
                std::string_view Outcome{"carrier_no_match"};
                if (FailureCode == Prism::Fault::Code::Timeout)
                {
                    Outcome = "client_hello_timeout";
                }
                else if (FailureCode == Prism::Fault::Code::Canceled)
                {
                    Outcome = "cancelled";
                }
                std::string NativeErrorText;
                if (ProbeResult.NativeError)
                {
                    NativeErrorText = ProbeResult.NativeError.message();
                }
                const auto FaultText = Prism::Diagnose::PascalCaseToken(Prism::Fault::Describe(FailureCode));
                const auto OutcomeText = Prism::Diagnose::PascalCaseToken(Outcome);
                if (NativeErrorText.empty())
                {
                    (void)SessionSupport::LogWriter::WriteLog(
                        SessionSupport::LogTarget{Prism::Diagnose::LogLevel::Warn, Run.LogState->Trace},
                        "CarrierProbeFailed Outcome={} FaultCode={}", OutcomeText, FaultText);
                }
                else
                {
                    (void)SessionSupport::LogWriter::WriteLog(
                        SessionSupport::LogTarget{Prism::Diagnose::LogLevel::Warn, Run.LogState->Trace},
                        "CarrierProbeFailed Outcome={} FaultCode={} Error={}", OutcomeText, FaultText,
                        NativeErrorText);
                }
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::CarrierProbeCompleted, FailureCode);
                }
                co_return Prism::Fault::Failure{FailureCode, ProbeResult.NativeError};
            }

            Run.Inbound = std::move(ProbeResult.Transport);
            if (const auto Stored = IoInstall::Inbound(*Run.Active, Run.Inbound); !Stored)
            {
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::CarrierProbeCompleted, Stored.error().Code);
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
                SessionSupport::RecordClientHello(Run.LogState->Trace, ProbeResult.ClientHello);
                co_return co_await CommitNativeTls(Run, HandshakeDeadline);
            }
        }
        co_return Prism::Fault::Failure{};
    }

    auto RecAdmit::CommitNativeTls(RunContext& Run,
                                                      std::chrono::steady_clock::time_point HandshakeDeadline)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto TlsResult = co_await Prism::Transport::UpgradeNativeTls(Prism::Transport::NativeTlsRequest{
            std::move(Run.Inbound), Run.Services->NativeTls,
            HandshakeDeadline - std::chrono::steady_clock::now(), Run.Services->Bytes});
        if (Prism::Fault::Failed(TlsResult.Failure.Code) || !TlsResult.Transport || !TlsResult.Attempted)
        {
            auto FailureCode = TlsResult.Failure.Code;
            if (FailureCode == Prism::Fault::Code::Success)
                FailureCode = Prism::Fault::Code::ProtocolError;
            const auto Outcome = SessionSupport::ClassifyNativeTlsFailure(TlsResult);
            const auto ErrorText = SessionSupport::FormatErrorCode(TlsResult.Failure.Native);
            const auto FaultText = Prism::Text::PascalCaseValue(Prism::Fault::Describe(FailureCode));
            const auto OutcomeText = Prism::Text::PascalCaseValue(Outcome);
            auto FailureContext = Run.LogState->Trace;
            FailureContext =
                FailureContext.With(Prism::Diagnose::Fields::Stage, std::string_view{"CarrierCommit"});
            FailureContext = FailureContext.With(Prism::Diagnose::Fields::Status, OutcomeText.View());
            FailureContext = FailureContext.With(Prism::Diagnose::Fields::FaultCode, FaultText.View());
            if (TlsResult.Failure.Native)
                FailureContext = FailureContext.With(Prism::Diagnose::Fields::NativeError, ErrorText.View());
            (void)SessionSupport::LogWriter::WriteLog(
                SessionSupport::LogTarget{Prism::Diagnose::LogLevel::Warn, FailureContext},
                "CarrierCommitFailed Outcome={} FaultCode={} Error={}", OutcomeText, FaultText, ErrorText);
            co_return Prism::Fault::Failure{FailureCode,
                                            static_cast<std::error_code>(TlsResult.Failure.Native)};
        }
        Run.Inbound = std::move(TlsResult.Transport);
        if (const auto Stored = IoInstall::Inbound(*Run.Active, Run.Inbound); !Stored)
        {
            co_return Stored.error();
        }
        SessionSupport::RecordTlsNegotiation(Run.LogState->Trace, Run.Inbound);
        co_return Prism::Fault::Failure{};
    }

    auto RecAdmit::ApplyNegotiatedTlsRoute(RunContext& Run)
        -> bool
    {
        auto Route = Detail::ResolveNegotiatedTlsRoute(Run.Profile.get(), Run.Recognition.Carrier,
                                                       Run.Recognition.Candidate);
        if (!Route)
        {
            return false;
        }
        if (!Route->has_value())
        {
            return true;
        }
        const auto& Candidate = **Route;
        if (Candidate.Id() != Run.Recognition.Candidate)
            Run.Recognition.PreparedState.reset();
        Run.Recognition.Candidate = Candidate.Id();
        Run.Recognition.CandidateName = Candidate.Name();
        Run.Recognition.detected = Candidate.Protocol();
        return true;
    }

    auto RecAdmit::Recognize(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Run.Profile)
        {
            Prism::Recognition::Pipeline Recognizer(Run.Profile, Run.Services->Bytes, Run.LogState->Trace);
            Prism::Recognition::RecognitionControl RecognitionControl;
            RecognitionControl.Cancelled = [Control = Run.Control] { return Control->IsCancelled(); };
            RecognitionControl.Wait =
                [Cancellation = Run.Cancellation] { return WaitRecognitionCancellation(Cancellation); };
            const auto LogRequest = SessionSupport::RecognitionLogRequest{
                Prism::Diagnose::LogLevel::Warn, "close", Run.Recognition, Prism::Fault::Code::Success,
                Run.ProtocolNameForLog};
            const auto ReportCloseFailure =
                [Active = Run.Active, LogState = Run.LogState, Profile = Run.Profile, LogRequest]()
            {
                SessionSupport::LogWriter Logger{LogState, Profile};
                ReportRecognitionCloseFailure(Active, Logger, LogRequest);
            };
            RecognitionControl.CancelTransport = [ReportCloseFailure] { ReportCloseFailure(); };
            RecognitionControl.WaitCancellationSafe = true;
            auto MaxProbeBytes = Prism::Recognition::MaxTlsClientHelloBytes;
            if (Run.Profile)
            {
                MaxProbeBytes = Run.Profile->Budget().MaxProbeBytes;
            }
            Prism::Recognition::ProbeBuf Probe(MaxProbeBytes, Run.Services->Bytes);
            Run.Recognition =
                co_await Recognizer.Recognize(std::move(Run.Inbound), Probe, std::move(RecognitionControl));
            if (Run.Recognition.transport)
            {
                if (const auto Stored =
                        IoInstall::Inbound(*Run.Active, Run.Recognition.transport);
                    !Stored)
                {
                    co_return Stored.error();
                }
            }
            if (Run.Recognition.Cancelled || Run.Control->IsCancelled())
            {
                Run.Logger.WriteRecognition(
                    SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Trace, "recognition",
                                                          Run.Recognition, Prism::Fault::Code::Canceled});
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
                SessionSupport::RecordTlsNegotiation(Run.LogState->Trace, Run.Recognition.transport);
            }
            WriteRecognitionOutcome(Run);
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

    auto RecAdmit::ResolveFactory(RunContext& Run)
        -> std::expected<std::shared_ptr<Prism::Contract::StrmFact>, Prism::Fault::Failure>
    {
        std::shared_ptr<Prism::Contract::StrmFact> Acceptor;
        if (Run.Profile)
        {
            if (!Run.Recognition.success ||
                Run.Recognition.Status != Prism::Recognition::RecognitionStatus::Accepted ||
                Run.Recognition.Candidate == Prism::Recognition::InvalidCandidate)
            {
                auto FailureCode = Run.Recognition.FaultCode;
                if (FailureCode == Prism::Fault::Code::Success)
                {
                    FailureCode = Prism::Fault::Code::ProtocolError;
                }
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
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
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
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
            }
            Acceptor = Run.AcceptProtocol;
        }
        return Acceptor;
    }

    auto RecAdmit::PublishSessionRegistration(RunContext& Run)
        -> Prism::Fault::Failure
    {
        if (Run.Registration && *Run.Registration)
        {
            const auto Identity = Run.Control->CurrentIdentity();
            Prism::Runtime::SessInfo Info;
            Info.Id = Run.Registration->Id();
            Info.AccountId = Run.DataPlane.AccountId;
            Info.AccountRuntime = Run.DataPlane.AccountLease.RuntimeIdentity();
            Info.identity = Run.DataPlane.Identity;
            Info.peer = Run.SourceIp;
            const auto Text = Prism::Network::ToText(Run.DataPlane.Target.Host);
            Info.Target = Text.View();
            if (Run.DataPlane.Target.Port != 0)
            {
                Info.Target += ":";
                Info.Target += std::to_string(Run.DataPlane.Target.Port);
            }
            Info.Protocol = static_cast<std::uint16_t>(Run.DataPlane.Protocol);
            Info.Worker = Identity.WorkerId;
            Info.Generation = Identity.Generation;
            if (!Run.Registration->Update(std::move(Info)))
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
        }
        return Prism::Fault::Failure{};
    }

    auto RecAdmit::Accept(RunContext& Run,
                                             std::shared_ptr<Prism::Contract::StrmFact> Acceptor)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Run.DataPlane.Protocol = Run.Recognition.detected;
        auto Carrier = std::move(Run.Recognition.transport);
        Run.TaskIdentity = Run.Control->CurrentIdentity();
        if (const auto Stored = IoInstall::Inbound(*Run.Active, Carrier); !Stored)
            co_return Stored.error();
        if (Acceptor)
        {
            Run.ProtocolNameForLog = std::string(Acceptor->Name());
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptStarted);
            }
            auto Accepted = co_await Acceptor->Accept(Prism::Contract::StreamAcceptInput{
                std::move(Carrier),
                Prism::Contract::ReqMeta{Run.TaskIdentity, Run.SourceIp, Run.LogState->Trace},
                Run.Services->Bytes, Run.Services->GenerationUseState,
                std::move(Run.Recognition.PreparedState)});
            if (!Accepted)
            {
                const auto Error = Accepted.error().Code;
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted, Error);
                }
                Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{
                    Prism::Diagnose::LogLevel::Warn, "accept", Run.Recognition, Error, Run.ProtocolNameForLog,
                    Accepted.error().Native});
                co_return Accepted.error();
            }
            Run.DataPlane = std::move(*Accepted);
            const auto Installed = IoInstall::AcceptedDataPlane(*Run.Active, Run.DataPlane);
            if (!Installed)
            {
                if (Run.TraceWriter)
                {
                    Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted,
                                            Installed.error().Code);
                }
                co_return Installed.error();
            }
            if (!Run.DataPlane.HasTransport())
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
                Run.TraceWriter->SetAccount(Run.DataPlane.AccountId);
                Run.TraceWriter->SetTaskIdentity(Run.TaskIdentity);
                Run.TraceWriter->Record(SessionTraceStage::ProtocolAcceptCompleted,
                                        Prism::Fault::Code::Success);
            }
        }
        else
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        if (Run.DataPlane.ProtocolAuthenticated)
        {
            if (Run.TraceWriter)
            {
                Run.TraceWriter->Record(SessionTraceStage::AuthenticationConfirmed,
                                        Prism::Fault::Code::Success);
            }
            Run.Logger.WriteAuthenticationInfo(Run.DataPlane, Run.SourceIp);
        }
        const auto InnerProtocol = Run.DataPlane.Protocol;
        if (InnerProtocol != Prism::Contract::ProtocolType::Unknown &&
            InnerProtocol != Run.Recognition.detected)
        {
            Run.Recognition.detected = InnerProtocol;
            Run.Recognition.CandidateName =
                "protocol-" + std::string(Prism::Contract::ToStringView(InnerProtocol));
            if (!Run.Recognition.scheme.empty())
            {
                Run.Recognition.CandidateName += "+" + Run.Recognition.scheme;
            }
        }
        if (Run.Services->Traffic && Run.DataPlane.Protocol != Prism::Contract::ProtocolType::Unknown)
        {
            const auto Identity = Run.Control->CurrentIdentity();
            Run.Services->Traffic->Report(Prism::Foundation::TrafficEvent{
                .Generation = Identity.Generation,
                .Worker = Identity.WorkerId,
                .Session = Identity.SessionId,
                .Account = Run.DataPlane.AccountId,
                .Kind = Prism::Foundation::TrafficEventKind::ProtocolAssociated,
                .Protocol = static_cast<std::uint64_t>(Run.DataPlane.Protocol)});
        }
        const auto RegistrationError = PublishSessionRegistration(Run);
        if (RegistrationError.Failed())
            co_return RegistrationError;
        co_return Prism::Fault::Failure{};
    }

    auto RecAdmit::RecognitionFailure(const Prism::Recognition::RecognizeResult& Result,
                                                         const Prism::Fault::Code Fallback) noexcept
        -> Prism::Fault::Failure
    {
        auto Code = Result.FaultCode;
        if (Code == Prism::Fault::Code::Success)
        {
            Code = Fallback;
        }
        return {Code, static_cast<std::error_code>(Result.NativeError)};
    }
}
