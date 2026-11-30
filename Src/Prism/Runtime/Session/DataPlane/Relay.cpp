/** @file Relay.cpp @brief Session 类型化数据面生命周期实现。 */
#include <Prism/Runtime/Middleware/Builtin/Dial.hpp>
#include <Prism/Runtime/Middleware/Builtin/Pad.hpp>
#include <Prism/Runtime/Middleware/Builtin/Relay.hpp>
#include <Prism/Runtime/Session/CarrierInstallation.hpp>
#include <Prism/Runtime/Session/ClosePolicy.hpp>
#include <Prism/Runtime/Session/DataPlaneRelay.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <memory>
#include <new>
#include <utility>

#include "NativeRelay.hpp"

namespace Prism::Runtime
{
    namespace
    {
        [[nodiscard]] auto CanUseNativeRelay(const SessionRunContext& Run) noexcept -> bool
        {
            const auto Protocol = Run.Context.DataPlane.Protocol;
            const bool Supported = Protocol == Prism::Contract::ProtocolType::Socks5 ||
                Protocol == Prism::Contract::ProtocolType::Http ||
                Protocol == Prism::Contract::ProtocolType::Vless;
            const bool HasPad = Run.Context.Pad && Run.Context.Pad->Enabled;
            return Supported && !HasPad && !Run.HasOutboundDecorator &&
                Run.Recognition.Carrier.Carrier.empty() && Run.Context.RelayBuffers &&
                Run.Context.BufferSize >= 2U &&
                Run.Context.BufferSize <= Prism::Transport::RelayLaneInput::MaxBufferSize;
        }

        auto ReportRelayFailureDetails(const SessionRunContext& Run,
            const Prism::Middleware::Builtin::RelayMiddleware& Relay) -> void
        {
            const auto& Directions = Relay.LastDirectionFailures();
            const auto& Totals = Relay.LastTotals();
            const auto& Carrier = Run.Recognition.Carrier.Carrier;
            (void)Prism::Diagnose::Warn(Run.LogState->Trace,
                "RelayFailureDetails Carrier={} UploadFault={} UploadBytes={} UploadNative={}/{} "
                "DownloadFault={} DownloadBytes={} DownloadNative={}/{}",
                Carrier.empty() ? "raw" : Carrier, Prism::Fault::Describe(Directions[0].Code), Totals[0],
                Directions[0].Native.category().name(), Directions[0].Native.value(),
                Prism::Fault::Describe(Directions[1].Code), Totals[1], Directions[1].Native.category().name(),
                Directions[1].Native.value());
        }
    } // namespace

    auto SessionDataPlaneRelay::Run(SessionRunContext& Run) -> Net::awaitable<Prism::Fault::Failure>
    {
        auto& Context = Run.Context;
        const auto* InitialStreamData = Context.DataPlane.Stream();
        Run.HasOutboundDecorator =
            InitialStreamData && static_cast<bool>(InitialStreamData->OutboundDecorator);
        if (Context.DataPlane.IsMux())
        {
            co_return co_await RunMux(Run);
        }
        if (Context.DataPlane.Datagram())
        {
            co_return co_await RunDatagram(Run);
        }
        co_return co_await RunStream(Run);
    }

    auto SessionDataPlaneRelay::RunMux(SessionRunContext& Run) -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Run.Services || !Run.Services->GenerationUseState)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
        auto* Plane = Run.Context.DataPlane.Mux();
        if (!Plane || !Plane->Session)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        const auto Owner = Plane->Session;
        Run.LogState->MarkStage("Relay");
        Prism::Contract::MuxRootRequest Request;
        Request.Lease = std::move(Run.Context.AccountLease());
        Request.GenerationUseState = Run.Services->GenerationUseState;
        Request.Metadata.TaskIdentity = Run.Context.TaskIdentity;
        Request.Metadata.SourceIp = Run.Context.SourceIp;
        if (Run.Services)
            Request.Metadata.Trace = Run.Services->ProcessContext;
        if (Run.Control)
        {
            try
            {
                auto Catalog = std::make_shared<Prism::Contract::Ingress::StreamCatalog>();
                if (Run.Control->AttachStreamCatalog(Catalog))
                {
                    Request.StreamCatalogOwner = std::move(Catalog);
                }
            }
            catch (const std::bad_alloc&)
            {
                // 查询目录是可选观察能力；分配失败不改变已经接受的 mux 数据面。
            }
        }
        const auto MuxResult = co_await Owner->Run(std::move(Request));
        Owner->Close();
        if (!MuxResult)
        {
            co_return MuxResult.error();
        }
        co_return Prism::Fault::Failure{};
    }

    auto SessionDataPlaneRelay::RunDatagram(SessionRunContext& Run) -> Net::awaitable<Prism::Fault::Failure>
    {
        auto* Datagram = Run.Context.DataPlane.Datagram();
        if (!Datagram || !Datagram->Session)
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "relay", Run.Recognition, Prism::Fault::Code::NotSupported, Run.Context.ProtocolNameForLog});
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        Run.LogState->MarkStage("Relay");
        const auto DatagramEc = co_await Datagram->Session->Run();
        Datagram->Session->Close();
        if (!DatagramEc)
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "relay", Run.Recognition, DatagramEc.error().Code, Run.Context.ProtocolNameForLog});
        }
        if (!DatagramEc)
            co_return DatagramEc.error();
        co_return Prism::Fault::Failure{};
    }

    auto SessionDataPlaneRelay::RunStream(SessionRunContext& Run) -> Net::awaitable<Prism::Fault::Failure>
    {
        auto& Context = Run.Context;
        Run.LogState->MarkStage("Authentication");

        auto ReplyCarrier = Context.Inbound();
        Prism::Middleware::Builtin::PadMiddleware Decoration;
        const auto DecorationFailure = co_await Decoration.Handle(Context.Inbound(), Context);
        if (DecorationFailure.Failed())
        {
            const auto Stored = SessionCarrierInstallation::Inbound(*Run.Active, Context.Inbound());
            if (!Stored)
            {
                ReportCarrierInstallationFailure(Run, Stored.error());
                Context.PostDial() = {};
            }
            else
            {
                const auto ReplyFailure =
                    co_await InvokePostDial(Context, std::move(ReplyCarrier), DecorationFailure);
                if (ReplyFailure.Failed())
                {
                    Run.Logger.WriteRecognition(
                        SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "response",
                            Run.Recognition, ReplyFailure.Code, Context.ProtocolNameForLog});
                }
            }
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "middleware", Run.Recognition, DecorationFailure.Code, Context.ProtocolNameForLog});
            co_return DecorationFailure;
        }
        Run.Logger.WriteRequestInfo(Context);
        Run.LogState->MarkStage("Dial");
        co_return co_await RunDialAndRelay(Run, std::move(ReplyCarrier));
    }

    auto SessionDataPlaneRelay::RunDialAndRelay(SessionRunContext& Run,
        Prism::SharedTransmission ReplyCarrier) -> Net::awaitable<Prism::Fault::Failure>
    {
        auto& Context = Run.Context;
        Prism::Middleware::Builtin::DialMiddleware Dial(Run.Dial);
        if (Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::OutboundResolveDialStarted);
        }
        auto DialFailure = co_await Dial.Handle(Context.Inbound(), Context);
        std::unique_ptr<Prism::Transport::IByteStream> NativeStream;
        if (!DialFailure.Failed() && std::holds_alternative<Net::ip::tcp::socket>(Context.Outbound) &&
            CanUseNativeRelay(Run))
        {
            const auto* Stream = Context.DataPlane.Stream();
            if (!Stream || !Stream->RelayReadLimit)
                Context.BufferSize = Run.Services->NativeRelayBufferSize;
            auto Prepared = PrepareNativeRelay(Run);
            if (Prepared)
                NativeStream = std::move(*Prepared);
            else
                DialFailure = Prepared.error();
        }
        if (auto* Socket = std::get_if<Net::ip::tcp::socket>(&Context.Outbound))
        {
            Context.Outbound =
                Prism::SharedTransmission{std::make_shared<Prism::Transport::Reliable>(std::move(*Socket))};
        }
        auto& Outbound = std::get<Prism::SharedTransmission>(Context.Outbound);
        if (Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::OutboundResolveDialCompleted, DialFailure.Code);
        }
        const auto InboundStored = SessionCarrierInstallation::Inbound(*Run.Active, Context.Inbound());
        if (!InboundStored)
            ReportCarrierInstallationFailure(Run, InboundStored.error());
        if (DialFailure.Failed())
        {
            const auto OutboundStored = SessionCarrierInstallation::Outbound(*Run.Active, Outbound);
            if (!OutboundStored)
                ReportCarrierInstallationFailure(Run, OutboundStored.error());
            if (!InboundStored || !OutboundStored)
            {
                Context.PostDial() = {};
            }
            else
            {
                const auto ReplyFailure =
                    co_await InvokePostDial(Context, std::move(ReplyCarrier), DialFailure);
                if (ReplyFailure.Failed())
                {
                    Run.Logger.WriteRecognition(
                        SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "response",
                            Run.Recognition, ReplyFailure.Code, Context.ProtocolNameForLog});
                }
            }
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "dial", Run.Recognition, DialFailure.Code, Context.ProtocolNameForLog});
            co_return DialFailure;
        }
        if (!InboundStored)
        {
            const auto OutboundStored = SessionCarrierInstallation::Outbound(*Run.Active, Outbound);
            if (!OutboundStored)
                ReportCarrierInstallationFailure(Run, OutboundStored.error());
            Context.PostDial() = {};
            co_return InboundStored.error();
        }

        if (Run.HasOutboundDecorator && !ApplyOutboundDecorator(Run))
        {
            const auto Stored = SessionCarrierInstallation::Outbound(*Run.Active, Outbound);
            const Prism::Fault::Failure DecoratorFailure{Prism::Fault::Code::IoError};
            if (!Stored)
            {
                ReportCarrierInstallationFailure(Run, Stored.error());
                Context.PostDial() = {};
            }
            else
            {
                const auto ReplyFailure =
                    co_await InvokePostDial(Context, std::move(ReplyCarrier), DecoratorFailure);
                if (ReplyFailure.Failed())
                {
                    Run.Logger.WriteRecognition(
                        SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "response",
                            Run.Recognition, ReplyFailure.Code, Context.ProtocolNameForLog});
                }
            }
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "response", Run.Recognition, Prism::Fault::Code::IoError, Context.ProtocolNameForLog});
            co_return DecoratorFailure;
        }
        const auto Stored = SessionCarrierInstallation::Outbound(*Run.Active, Outbound);
        if (!Stored)
        {
            ReportCarrierInstallationFailure(Run, Stored.error());
            Context.PostDial() = {};
            co_return Stored.error();
        }
        const auto* Stream = Context.DataPlane.Stream();
        const bool UsesNativeReply = NativeStream && Stream && Stream->NativeSuccessReply;
        auto ReplyFailure = Prism::Fault::Failure{};
        if (!UsesNativeReply)
        {
            ReplyFailure = co_await InvokePostDial(Context, std::move(ReplyCarrier), Prism::Fault::Failure{});
        }
        if (ReplyFailure.Failed())
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "response", Run.Recognition, ReplyFailure.Code, Context.ProtocolNameForLog});
            const auto Closed = SessionClosePolicy::CloseActive(Run.Active);
            if (!Closed && Closed.error().Code != ReplyFailure.Code)
            {
                Run.Logger.WriteRecognition(
                    SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "close",
                        Run.Recognition, Closed.error().Code, Context.ProtocolNameForLog});
            }
            co_return ReplyFailure;
        }

        if (NativeStream)
        {
            Run.LogState->MarkStage("Relay");
            if (Run.TraceWriter)
                Run.TraceWriter->Record(SessionTraceStage::RelayStarted);
            const auto Result = co_await Net::co_spawn(Context.Inbound()->Executor(),
                RunNativeRelay(Run, std::move(NativeStream)), Net::use_awaitable);
            if (Run.TraceWriter)
                Run.TraceWriter->Record(SessionTraceStage::RelayCompleted, Result.Failure.Code);
            if (Result.Failure.Failed())
            {
                Run.Logger.WriteRecognition(
                    SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn, "relay",
                        Run.Recognition, Result.Failure.Code, Context.ProtocolNameForLog});
            }
            co_return Result.Failure;
        }

        Prism::Middleware::Builtin::RelayMiddleware Relay(nullptr, Run.RelayIdleTimeout);
        Run.LogState->MarkStage("Relay");
        if (Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RelayStarted);
        }
        const auto RelayFailure = co_await Relay.Handle(Context.Inbound(), Context);
        if (Run.TraceWriter)
        {
            Run.TraceWriter->Record(SessionTraceStage::RelayCompleted, RelayFailure.Code);
        }
        if (RelayFailure.Failed())
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "relay", Run.Recognition, RelayFailure.Code, Context.ProtocolNameForLog});
            ReportRelayFailureDetails(Run, Relay);
        }
        co_return RelayFailure;
    }

    auto SessionDataPlaneRelay::ApplyOutboundDecorator(SessionRunContext& Run) -> bool
    {
        auto& Context = Run.Context;
        auto& Outbound = std::get<Prism::SharedTransmission>(Context.Outbound);
        const auto RawOutbound = Outbound;
        const auto* CurrentStreamData = Context.DataPlane.Stream();
        if (CurrentStreamData && CurrentStreamData->OutboundDecorator)
        {
            const auto& Decorator = CurrentStreamData->OutboundDecorator;
            Outbound = Decorator(std::move(Outbound));
            if (Outbound)
            {
                return true;
            }
        }
        if (RawOutbound)
        {
            Outbound = RawOutbound;
        }
        return false;
    }

    auto SessionDataPlaneRelay::ReportCarrierInstallationFailure(SessionRunContext& Run,
        const Prism::Fault::Failure& Failure) -> void
    {
        Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
            "carrier", Run.Recognition, Failure.Code, Run.Context.ProtocolNameForLog});
    }

    auto SessionDataPlaneRelay::InvokePostDial(Prism::Middleware::Context& Context,
        Prism::SharedTransmission ReplyCarrier, Prism::Fault::Failure Status)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto Callback = std::move(Context.PostDial());
        Context.PostDial() = {};
        if (!Callback)
        {
            co_return Prism::Fault::Failure{};
        }
        co_return co_await Callback(std::move(ReplyCarrier), Status);
    }
} // namespace Prism::Runtime
