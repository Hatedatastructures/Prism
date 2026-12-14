/**
 * @file Session.cpp
 * @brief 会话编排与 admission/relay 生命周期。
 */
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/NativeTls.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/DataRelay.hpp>
#include <Prism/Runtime/Session/Lifecycle/Admission.hpp>
#include <Prism/Runtime/Session/Lifecycle/CloseRule.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>
#include <Prism/Runtime/Session/Trace/Writer.hpp>
#include <Prism/Telemetry/Diagnostic/Format/FieldKey.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <format>
#include <new>
#include <system_error>
#include <utility>
#include <variant>

namespace Prism::Runtime::Detail
{
    RecognitionLatencyScope::RecognitionLatencyScope(
        std::shared_ptr<Prism::Foundation::RecognitionLatencySink> Sink,
        Prism::Foundation::RecognitionLatencySample Sample) noexcept
        : Sink_(std::move(Sink)), Sample_(Sample)
    {
        if (Sink_)
            Started_ = Clock::now();
    }

    RecognitionLatencyScope::~RecognitionLatencyScope() noexcept
    {
        if (!Sink_)
            return;
        const auto Elapsed =
            std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - Started_).count();
        Sample_.DurationMicroseconds = 0U;
        if (Elapsed > 0)
        {
            Sample_.DurationMicroseconds = static_cast<std::uint64_t>(Elapsed);
        }
        Sink_->ReportRecognitionLatency(Sample_);
    }
} // namespace Prism::Runtime::Detail

namespace Prism::Runtime
{
    auto RunContext::ReleaseCarrierViews() noexcept
        -> void
    {
        Inbound.reset();
        Recognition.transport.reset();
        DataPlane.PostDial = {};
        std::visit([](auto& Root) { Root.Transport.reset(); }, DataPlane.Root);
        if (auto* Datagram = DataPlane.Datagram())
            Datagram->Session.reset();
        if (auto* Mux = DataPlane.Mux())
            Mux->Session.reset();
    }

    Session::Session(SessionOptions Options)
        : Opts_(std::move(Options)), Services_(Opts_.Services), Control_(Opts_.Control),
          Active_(std::make_shared<ActTrans>())
    {
        if (!Control_)
            Control_ = std::make_shared<SessionControl>();
    }

    Session::~Session()
    {
        if (!Drained_.load(std::memory_order_acquire) && DeferredCleanup_)
            DeferredCleanup_->RequestRetirement();
    }

    auto Session::Control() const noexcept
        -> std::shared_ptr<SessionControl>
    {
        return Control_;
    }

    auto Session::Services() const noexcept
        -> SharedSessionServices
    {
        return Services_;
    }

    auto Session::SetGenerationUseLease(Prism::Foundation::GenerationUseLease Value) noexcept
        -> bool
    {
        if (!Value || GenerationUse_)
            return false;
        GenerationUse_ = std::move(Value);
        return true;
    }

    auto Session::SetDeferredCleanup(std::shared_ptr<Prism::Executor::ClosingResource> Value)
        -> void
    {
        DeferredCleanup_ = std::move(Value);
    }

    auto Session::SetRegistration(SessionRegistry::Registration Value)
        -> void
    {
        Registration_ = std::move(Value);
    }

    auto Session::SetTraceWriter(std::shared_ptr<SessionTraceWriter> Value) noexcept
        -> void
    {
        TraceWriter_ = std::move(Value);
    }

    auto Session::Cancel()
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Control_->Cancel();
    }

    auto Session::Close()
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Control_->CloseOnce();
    }

    auto Session::SetIngressGuard(std::shared_ptr<Prism::Foundation::IngressGuard> Value) noexcept
        -> void
    {
        Ingress_ = std::move(Value);
    }

    auto Session::Run(Prism::SharedIoTransport Inbound)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Drained_.store(false, std::memory_order_release);
        if (TraceWriter_)
        {
            TraceWriter_->SetTaskIdentity(Control_->CurrentIdentity());
            TraceWriter_->Record(SessionTraceStage::SessionStarted);
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto LogState = std::make_shared<SessionSupport::LogState>();
        Prism::Fault::Failure Result;
        auto CancellationReasonAtRunCompletion = SessionCancellationReason::None;
        try
        {
            Result = co_await RunCore(std::move(Inbound), LogState);
            CancellationReasonAtRunCompletion = Control_->CancellationReason();
        }
        catch (const boost::system::system_error& Error)
        {
            Result = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            CancellationReasonAtRunCompletion = Control_->CancellationReason();
        }
        catch (const std::system_error& Error)
        {
            Result = Prism::Fault::FromNative(Error.code());
            CancellationReasonAtRunCompletion = Control_->CancellationReason();
        }
        catch (const std::bad_alloc&)
        {
            Result = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)};
            CancellationReasonAtRunCompletion = Control_->CancellationReason();
        }
        catch (...)
        {
            Result = Prism::Fault::Failure{Prism::Fault::Code::GenericError};
            CancellationReasonAtRunCompletion = Control_->CancellationReason();
        }
        LogState->FinalCode = Result.Code;
        const auto Closed = CloseRule::CloseAndLog({Control_, Active_, LogState});
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Delivered = co_await Control_->AwaitDelivery();
        RunFailure_ = Result;
        if (!Closed)
            CloseFailure_ = Closed.error();
        if (!Delivered)
            DeliveryFailure_ = Delivered.error();
        ShutdownAtRunCompletion_ = CancellationReasonAtRunCompletion == SessionCancellationReason::Shutdown;
        DrainReady_.store(true, std::memory_order_release);
        co_return co_await FinishDrain();
    }

    auto Session::ContinueDrain()
        -> Net::awaitable<Prism::Fault::Failure>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!DrainReady_.load(std::memory_order_acquire) || !HasRetryableDrain())
            co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        co_return co_await FinishDrain();
    }

    auto Session::FinishDrain()
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (DrainRunning_.exchange(true, std::memory_order_acq_rel))
            co_return Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};

        struct DrainLease final
        {
            std::atomic<bool>& Running;
            ~DrainLease() { Running.store(false, std::memory_order_release); }
        } Lease{DrainRunning_};

        RetryableDrain_.store(false, std::memory_order_release);
        const std::array Retirements{InboundRetirement_, OutboundRetirement_};
        std::array<Prism::Fault::Failure, 2> AttemptFailures;
        for (std::size_t Index = 0; Index < Retirements.size(); ++Index)
        {
            const auto& Owner = Retirements[Index];
            if (!Owner || Owner->IsRetired())
                continue;
            const auto Receipt = Owner->RequestRetirementReceipt();
            if (!Receipt)
                AttemptFailures[Index] = Receipt.error();
        }
        for (std::size_t Index = 0; Index < Retirements.size(); ++Index)
        {
            const auto& Owner = Retirements[Index];
            if (!Owner || Owner->IsRetired())
                continue;
            auto Failure = Owner->Failure();
            if (!Failure.Failed())
                Failure = AttemptFailures[Index];
            auto Pending = Failure;
            if (!Failure.Failed())
                Pending = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            const bool Retryable = Owner->CanRetry();
            if (!RunFailure_.Failed())
                RunFailure_ = Pending;
            const auto First = RunFailure_;
            RetryableDrain_.store(Retryable, std::memory_order_release);
            if (!Retryable)
                RecordClosed(First);
            co_return First;
        }
        InboundRetirement_.reset();
        OutboundRetirement_.reset();
        std::expected<void, Prism::Fault::Failure> Retired;
        AdmissionDrainResult AdmissionDrain{true, {}};
        if (Active_->IsRetired())
        {
            Retired = {};
            if (AdmissionOwner_)
                AdmissionDrain = co_await DrainAdmissionOwner();
        }
        else if (AdmissionOwner_)
        {
            using Net::experimental::awaitable_operators::operator&&;
            auto Combined = co_await (Active_->Finalize() && DrainAdmissionOwner());
            Retired = std::move(std::get<0>(Combined));
            AdmissionDrain = std::move(std::get<1>(Combined));
        }
        else
        {
            Retired = co_await Active_->Finalize();
        }
        if (CloseFailure_.Failed())
        {
            RecordClosed(CloseFailure_);
            co_return CloseFailure_;
        }
        if (DeliveryFailure_.Failed())
        {
            RecordClosed(DeliveryFailure_);
            co_return DeliveryFailure_;
        }
        if (!Retired && !Active_->IsRetired())
        {
            RecordClosed(Retired.error());
            co_return Retired.error();
        }
        if (!AdmissionDrain.PhysicallyRetired)
        {
            auto Failure = AdmissionDrain.Failure;
            if (!Failure.Failed())
                Failure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            RecordClosed(Failure);
            co_return Failure;
        }
        const auto ChildTasksDrained = co_await Control_->Drain();
        if (!ChildTasksDrained)
        {
            RecordClosed(ChildTasksDrained.error());
            co_return ChildTasksDrained.error();
        }
        Drained_.store(true, std::memory_order_release);
        if (!Retired && !RunFailure_.Failed())
        {
            RecordClosed(Retired.error());
            co_return Retired.error();
        }
        if (AdmissionDrain.Failure.Failed() && !RunFailure_.Failed())
        {
            RecordClosed(AdmissionDrain.Failure);
            co_return AdmissionDrain.Failure;
        }
        auto FinalResult = RunFailure_;
        if (RunFailure_.Code == Prism::Fault::Code::Canceled && ShutdownAtRunCompletion_ &&
            Control_->CancellationReason() == SessionCancellationReason::Shutdown)
        {
            FinalResult = Prism::Fault::Failure{};
        }
        RecordClosed(FinalResult);
        co_return FinalResult;
    }

    auto Session::DrainAdmissionOwner()
        -> Net::awaitable<AdmissionDrainResult>
    {
        const auto Owner = AdmissionOwner_;
        if (!Owner)
            co_return AdmissionDrainResult{true, {}};
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Prism::Fault::Failure Failure;
        try
        {
            const auto Drained = co_await Owner->Drain();
            if (!Drained)
                Failure = Drained.error();
        }
        catch (...)
        {
            Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
        }
        const bool Retired = Owner->IsRetired();
        if (Retired)
            AdmissionOwner_.reset();
        co_return AdmissionDrainResult{Retired, Failure};
    }

    auto Session::IsDrained() const noexcept
        -> bool
    {
        return Drained_.load(std::memory_order_acquire);
    }

    auto Session::HasRetryableDrain() const noexcept
        -> bool
    {
        return RetryableDrain_.load(std::memory_order_acquire);
    }

    auto Session::RunCore(Prism::SharedIoTransport Inbound,
        const std::shared_ptr<SessionSupport::LogState>& LogState)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Net::any_io_executor SessionExecutor;
        if (Inbound)
            SessionExecutor = Inbound->Executor();
        if (Inbound)
        {
            if (!Prism::Executor::RunningInThisThread(SessionExecutor))
                co_await Net::dispatch(SessionExecutor, Net::use_awaitable);
            (void)Control_->Bind(SessionExecutor);
        }
        if (!Inbound)
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        const auto Domain = TransportDomain::Create(Inbound->Executor(), Inbound->Activity());
        if (!Domain)
            co_return Domain.error();
        auto Stored = Active_->StoreInbound(std::move(Inbound), *Domain);
        if (!Stored)
            co_return Stored.error();
        Inbound = std::move(*Stored);
        if (!Services_)
            co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};

        auto Trace = Services_->ProcessContext;
        const auto Identity = Control_->CurrentIdentity();
        if (TraceWriter_)
            TraceWriter_->SetTaskIdentity(Identity);
        // 仅在 Warn 及以上细粒度日志启用时才克隆 CtxStore 追加字段，避免 Error 模式下每连接多次全局上下文槽复制。
        if (Prism::Diagnose::Detail::IsEnabled(Trace, Prism::Diagnose::LogLevel::Warn))
        {
            if (Identity.WorkerId)
                Trace = Trace.With(Prism::Diagnose::Fields::Worker, Identity.WorkerId);
            if (Identity.SessionId)
                Trace = Trace.With(Prism::Diagnose::Fields::Session, Identity.SessionId);
            if (Identity.TaskId && (!Identity.SessionId || Identity.TaskId.Value() != Identity.SessionId.Value()))
                Trace = Trace.With(Prism::Diagnose::Fields::Task, Identity.TaskId);
            if (Identity.Generation && Identity.Generation.Value() > 1U)
                Trace = Trace.With(Prism::Diagnose::Fields::Generation, Identity.Generation);
        }
        LogState->Trace = Trace;

        RunContext Run;
        Run.Services = Services_;
        Run.Registration = &Registration_;
        Run.Control = Control_;
        Run.TraceWriter = TraceWriter_;
        Run.Active = Active_;
        Run.LogState = LogState;
        const bool DirectSingleProtocol = Services_->Profile &&
            Services_->Profile->Mode() == Prism::Recognition::RecognitionMode::Configured &&
            Services_->Profile->CandidateCount() == 1U && !Services_->Profile->HasTlsCandidate() &&
            !Services_->Profile->HasRoutes();
        if (!DirectSingleProtocol)
        {
            Run.Cancellation = std::make_shared<SessionCancellationChannel>(SessionExecutor, 1);
        }
        Run.AcceptProtocol = Services_->AcceptProtocol;
        Run.Profile = Services_->Profile;
        Run.ResolveCandidate = Services_->ResolveCandidate;
        Run.InboundRetirement = &InboundRetirement_;
        Run.OutboundRetirement = &OutboundRetirement_;
        Run.Inbound = std::move(Inbound);
        Run.Logger = SessionSupport::LogWriter{LogState, Run.Profile};
        Run.SourceIp = Opts_.SourceIp;
        LogState->SetSourceIp(Run.SourceIp);
        const auto Installed = CloseRule::InstallCancelHook(
            SessionCancellationRequest{Control_, Active_, LogState, Run.Cancellation, SessionExecutor});
        if (!Installed)
            co_return Installed.error();

        Prism::Fault::Failure AdmissionError;
        {
            Detail::RecognitionLatencyScope Measure(Services_->RecognitionLatency,
                Prism::Foundation::RecognitionLatencySample{.Generation = Identity.Generation,
                    .Worker = Identity.WorkerId,
                    .Session = Identity.SessionId,
                    .Ingress = Services_->IngressSlot});
            AdmissionError = co_await RecognitionAdmit::Run(Run);
        }
        AdmissionOwner_ = std::move(Run.DataPlane.AdmissionOwner);
        if (Ingress_ && Ingress_->IsEnabled() && (AdmissionError.Failed() || Run.DataPlane.ProtocolAuthenticated))
        {
            if (Opts_.SourceAddress)
            {
                (void)Ingress_->RecordAuthentication(*Opts_.SourceAddress, AdmissionError.Code);
            }
            else
            {
                boost::system::error_code PeerError;
                const auto Peer = Net::ip::make_address(Opts_.SourceIp, PeerError);
                if (!PeerError)
                    (void)Ingress_->RecordAuthentication(Peer, AdmissionError.Code);
            }
        }
        if (AdmissionError.Failed())
        {
            Run.ReleaseCarrierViews();
            co_return Prism::Fault::Failure{AdmissionError};
        }
        if (Run.DataPlane.IsStream())
        {
            Run.Budget = Prism::Account::TransferFor(Run.DataPlane.AccountLease.Binding());
            AccountLease_ = std::move(Run.DataPlane.AccountLease);
        }
        const auto RelayFailure = co_await DataRelay::Run(Run);
        Run.ReleaseCarrierViews();
        co_return RelayFailure;
    }

    auto Session::RecordClosed(const Prism::Fault::Failure& Failure) noexcept
        -> void
    {
        if (TraceWriter_)
            TraceWriter_->Record(SessionTraceStage::SessionClosed, Failure.Code);
    }
} // namespace Prism::Runtime
