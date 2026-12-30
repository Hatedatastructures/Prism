/**
 * @file DataRelay.cpp
 * @brief 会话数据面分派和 TCP 拨号交付。
 */
#include <Prism/Network/Relay.hpp>
#include <Prism/Runtime/Session/DataRelay.hpp>
#include <Prism/Runtime/Session/IoInstall.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>

#include <boost/system/system_error.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <new>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Runtime
{
    namespace
    {
        using RelayRetirement = std::shared_ptr<Prism::Transport::RelaySessionRetirement>;

        /**
         * @brief 按登记方向选择会话的退休槽位。
         * @param Direction 零表示入站，其余值选择出站。
         * @param Inbound 入站退休槽位。
         * @param Outbound 出站退休槽位。
         * @return 与方向对应的槽位，借用期限由调用方保证。
         */
        [[nodiscard]] auto SelectRetirementSlot(const std::size_t Direction, RelayRetirement* Inbound,
            RelayRetirement* Outbound)
            -> RelayRetirement*
        {
            if (Direction == 0)
            {
                return Inbound;
            }
            return Outbound;
        }

        /** @brief 记录转发首因以及两方向此时已交付的字节。
         * @param Run 持有连接日志和识别结果。
         * @param Result 包含方向计数和原生错误。
         * @param Level 本次输出使用的日志级别。
         */
        auto ReportRelayFailureDetails(const RunContext& Run, const Prism::Network::Relay::Result& Result,
            const Prism::Diagnose::LogLevel Level)
            -> void
        {
            const auto& Directions = Result.DirectionFailure;
            const auto& Totals = Result.Total;
            const auto& Carrier = Run.Recognition.Carrier.Carrier;
            std::string CarrierName{"raw"};
            if (!Carrier.empty())
            {
                CarrierName = Carrier;
            }
            (void)SessionSupport::LogWriter::WriteLog(
                SessionSupport::LogTarget{Level, Run.LogState->Trace},
                "RelayFailureDetails Carrier={} UploadFault={} UploadBytes={} UploadNative={}/{} "
                "DownloadFault={} DownloadBytes={} DownloadNative={}/{}",
                CarrierName, Prism::Fault::Describe(Directions[0].Code), Totals[0],
                Directions[0].Native.category().name(), Directions[0].Native.value(),
                Prism::Fault::Describe(Directions[1].Code), Totals[1], Directions[1].Native.category().name(),
                Directions[1].Native.value());
        }

        /** @brief 发起一次上游拨号并统一回传异常。
         * @param Dial 借用至拨号完成的上游服务。
         * @param Target 借用至拨号完成的地址。
         * @return 已连接端点或拨号首因，取消后沿拨号服务等待候选退出。
         */
        [[nodiscard]] auto DialEndpoint(const Prism::Network::DialStreamFn& Dial,
            const Prism::Network::Target& Target)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        {
            if (!Dial)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            try
            {
                co_return co_await Dial(Target);
            }
            catch (const boost::system::system_error& Error)
            {
                co_return std::unexpected(
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
            }
            catch (const std::system_error& Error)
            {
                co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
            }
            catch (const std::bad_alloc&)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            catch (...)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
        }

        /** @brief 记录最终阶段的失败以及失败应答的次要错误。
         * @param Run 保有日志与识别结果的会话。
         * @param Result Net 交付的转发结果。
         */
        auto ReportRelayResult(RunContext& Run, const Prism::Network::Relay::Result& Result)
            -> void
        {
            if (Result.FailureReply.Failed())
                Run.Logger.WriteRecognition({Prism::Diagnose::LogLevel::Warn, "response", Run.Recognition,
                    Result.FailureReply.Code, Run.ProtocolNameForLog, Result.FailureReply.Native});
            if (Result.Failure.Succeeded())
                return;
            auto Stage = "relay";
            if (Result.ReplyFailed)
            {
                Stage = "response";
            }
            else if (Result.SetupFailed)
            {
                Stage = "dial";
            }
            const auto FailureCode = Result.Failure.Code;
            const bool BenignTeardown = !Result.ReplyFailed && !Result.SetupFailed &&
                ((FailureCode == Prism::Fault::Code::Timeout && !Result.Failure.Native) ||
                    FailureCode == Prism::Fault::Code::Canceled ||
                    FailureCode == Prism::Fault::Code::ConnectionAborted ||
                    FailureCode == Prism::Fault::Code::ConnectionReset ||
                    FailureCode == Prism::Fault::Code::Eof);
            auto Level = Prism::Diagnose::LogLevel::Warn;
            if (BenignTeardown)
            {
                Level = Prism::Diagnose::LogLevel::Debug;
            }
            Run.Logger.WriteRecognition({Level, Stage, Run.Recognition, Result.Failure.Code,
                Run.ProtocolNameForLog, Result.Failure.Native});
            if (!Result.ReplyFailed && !Result.SetupFailed)
                ReportRelayFailureDetails(Run, Result, Level);
        }
    } // namespace

    auto DataRelay::Run(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Run.DataPlane.IsMux())
            co_return co_await RunMux(Run);
        if (Run.DataPlane.IsDatagram())
            co_return co_await RunDatagram(Run);
        co_return co_await RunStream(Run);
    }

    auto DataRelay::RunMux(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Run.Services || !Run.Services->GenerationUseState)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
        auto* Plane = Run.DataPlane.Mux();
        if (!Plane || !Plane->Session)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        Run.Logger.WriteRequestInfo(Run.DataPlane, Run.SourceIp, Run.Recognition.Carrier.Carrier);
        const auto Owner = Plane->Session;
        Prism::Contract::MuxRootRequest Request;
        Request.Lease = std::move(Run.DataPlane.AccountLease);
        Request.GenerationUseState = Run.Services->GenerationUseState;
        Request.Metadata.TaskIdentity = Run.TaskIdentity;
        Request.Metadata.SourceIp = Run.SourceIp;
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

    auto DataRelay::RunDatagram(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto* Datagram = Run.DataPlane.Datagram();
        if (!Datagram || !Datagram->Session)
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "relay", Run.Recognition, Prism::Fault::Code::NotSupported, Run.ProtocolNameForLog});
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }
        Run.Logger.WriteRequestInfo(Run.DataPlane, Run.SourceIp, Run.Recognition.Carrier.Carrier);
        const auto DatagramEc = co_await Datagram->Session->Run();
        Datagram->Session->Close();
        if (!DatagramEc)
        {
            Run.Logger.WriteRecognition(SessionSupport::RecognitionLogRequest{Prism::Diagnose::LogLevel::Warn,
                "relay", Run.Recognition, DatagramEc.error().Code, Run.ProtocolNameForLog});
            co_return DatagramEc.error();
        }
        co_return Prism::Fault::Failure{};
    }

    auto DataRelay::RunStream(RunContext& Run)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto* Stream = Run.DataPlane.Stream();
        if (!Stream || !Stream->Transport || !Run.Services)
            co_return Prism::Fault::Failure{Prism::Fault::Code::BadGateway};
        if (!Run.InboundRetirement || !Run.OutboundRetirement || *Run.InboundRetirement ||
            *Run.OutboundRetirement)
            co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};

        Run.Logger.WriteRequestInfo(Run.DataPlane, Run.SourceIp, Run.Recognition.Carrier.Carrier);
        if (Run.TraceWriter)
            Run.TraceWriter->Record(SessionTraceStage::OutboundResolveDialStarted);
        auto Outbound = co_await DialEndpoint(Run.Services->Dial, Run.DataPlane.Target);
        Prism::Fault::Failure DialFailure;
        if (!Outbound)
        {
            DialFailure = Outbound.error();
        }
        if (Run.TraceWriter)
            Run.TraceWriter->Record(SessionTraceStage::OutboundResolveDialCompleted, DialFailure.Code);

        Prism::Foundation::TrafficObservation Observation{Run.Services->Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Run.TaskIdentity.Generation,
                .Worker = Run.TaskIdentity.WorkerId,
                .Session = Run.TaskIdentity.SessionId,
                .Stream = Run.TaskIdentity.StreamId,
                .Task = Run.TaskIdentity.TaskId,
                .Account = Run.DataPlane.AccountId,
                .Protocol = static_cast<std::uint64_t>(Run.DataPlane.Protocol)}};
        auto BufferSize = std::size_t{16U * 1024U};
        if (Run.Services->Bytes)
        {
            BufferSize = (std::min)(std::size_t{64U * 1024U}, Run.Services->Bytes->BlockSize());
        }
        Prism::Network::Relay::Request Request{.Inbound = Stream->Transport,
            .Outbound = [&]() -> Prism::Network::DialStream
            {
                if (Outbound)
                {
                    return std::move(*Outbound);
                }
                return {};
            }(),
            .BufferSize = BufferSize,
            .IdleTimeout = Run.Services->RelayIdleTimeout,
            .Observation = Observation,
            .Bytes = Run.Services->Bytes,
            .FirstTransfer = Run.TraceWriter,
            .RelayBuffers = Run.Services->RelayBuffers,
            .NativeBufferSize = Run.Services->NativeRelayBufferSize,
            .SetupFailure = DialFailure,
            .ReadLimit = Stream->RelayReadLimit,
            .DecorateOutbound = std::move(Stream->OutboundDecorator),
            .Budget = std::move(Run.Budget)};
        Request.Register =
            [Active = Run.Active, Inbound = Run.InboundRetirement, OutboundSlot = Run.OutboundRetirement](
                Prism::Network::Relay::Registration& Item) -> std::expected<void, Prism::Fault::Failure>
        {
            if (Item.Outbound)
                return IoInstall::Outbound(*Active, Item.Outbound);
            auto* Slot = SelectRetirementSlot(Item.Direction, Inbound, OutboundSlot);
            *Slot = std::move(Item.Retirement);
            return {};
        };
        Request.IsCancelled = [Control = Run.Control]() noexcept
        { return Control && (Control->IsCancelled() || Control->IsClosing()); };
        if (auto Reply = std::exchange(Run.DataPlane.PostDial, {}))
        {
            Request.Reply = [Reply = std::move(Reply), Carrier = Stream->Transport](
                                Prism::Fault::Failure Status) mutable
            { return Reply(std::move(Carrier), Status); };
        }
        if (DialFailure.Succeeded())
        {
            if (Run.TraceWriter)
                Run.TraceWriter->Record(SessionTraceStage::RelayStarted);
        }
        const auto Result = co_await Prism::Network::Relay::Run(std::move(Request));
        if (Run.LogState)
        {
            Run.LogState->UploadBytes.store(Result.Total[0], std::memory_order_release);
            Run.LogState->DownloadBytes.store(Result.Total[1], std::memory_order_release);
        }
        if (DialFailure.Succeeded())
        {
            Observation.Complete(Result.Failure);
            if (Run.TraceWriter)
                Run.TraceWriter->Record(SessionTraceStage::RelayCompleted, Result.Failure.Code);
        }
        ReportRelayResult(Run, Result);
        co_return Result.Failure;
    }
} // namespace Prism::Runtime
