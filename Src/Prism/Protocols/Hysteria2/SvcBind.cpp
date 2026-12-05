/**
 * @file SvcBind.cpp
 * @brief Hysteria2 wire 请求到 owning network services 的转换。
 */
#include <Prism/Protocols/Hysteria2/Detail/Binding.hpp>

#include <Prism/Foundation/Utility/FlowSink.hpp>

#include <cstddef>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Hysteria2
{
    namespace Net = boost::asio;

    namespace
    {
        auto ReportStreamBytes(
            Prism::Foundation::TrafficObservation Observation,
            const std::size_t Uploaded,
            Prism::Fault::Failure Failure) noexcept
            -> void
        {
            Observation.Transfer(
                Uploaded, Prism::Foundation::TrafficObservation::Direction::Upload);
            Observation.Complete(Failure);
        }

        [[nodiscard]] auto RelayPrepared(
            const std::shared_ptr<Prism::Contract::StreamRelay>& Relay,
            const std::shared_ptr<Prism::Foundation::FlowSink>& Traffic,
            StreamRelayRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            auto Inbound = std::make_shared<Prism::Quic::StreamLink>(
                Request.Inbound->Executor(), Request.Inbound,
                std::move(Request.InitialReadTerminal));
            Prism::Foundation::TrafficObservation Observation{
                Traffic,
                Prism::Foundation::TrafficEvent{
                    .Generation = Request.Metadata.TaskIdentity.Generation,
                    .Worker = Request.Metadata.TaskIdentity.WorkerId,
                    .Session = Request.Metadata.TaskIdentity.SessionId,
                    .Stream = Request.Metadata.TaskIdentity.StreamId,
                    .Task = Request.Metadata.TaskIdentity.TaskId,
                    .Account = Request.AccountId}};
            std::size_t Offset = 0;
            while (Offset < Request.InitialPayload.size())
            {
                const auto Part = co_await Request.Outbound->WriteSome(
                    std::span(Request.InitialPayload).subspan(Offset));
                const auto Count = Part.Bytes;
                const auto Remaining = Request.InitialPayload.size() - Offset;
                if (Count <= Remaining)
                {
                    Offset += Count;
                }
                if (Part.Failure.Failed() || Count == 0 || Count > Remaining)
                {
                    auto Failure = Part.Failure;
                    if (Count > Remaining)
                    {
                        Failure = {Prism::Fault::Code::InvalidArgument};
                    }
                    else if (Failure.Succeeded())
                    {
                        Failure = {Prism::Fault::Code::WouldBlock};
                    }
                    ReportStreamBytes(Observation, Offset, Failure);
                    const auto InboundClose = Inbound->Close();
                    const auto OutboundClose = Request.Outbound->Close();
                    if (!InboundClose)
                    {
                        co_return InboundClose;
                    }
                    if (!OutboundClose)
                    {
                        co_return OutboundClose;
                    }
                    co_return std::unexpected(Failure);
                }
            }

            if (Request.InitialFin)
            {
                const auto Shutdown = co_await Request.Outbound->WriteShutdown();
                if (!Shutdown)
                {
                    ReportStreamBytes(Observation, Offset, Shutdown.error());
                    const auto InboundClose = Inbound->Close();
                    const auto OutboundClose = Request.Outbound->Close();
                    if (!InboundClose)
                    {
                        co_return InboundClose;
                    }
                    if (!OutboundClose)
                    {
                        co_return OutboundClose;
                    }
                    co_return Shutdown;
                }
            }

            Prism::Contract::StreamRelayRequest RelayRequest{
                .Inbound = std::move(Inbound),
                .Outbound = std::move(Request.Outbound),
                .Target = std::move(Request.Target),
                .AccountId = Request.AccountId,
                .Identity = std::move(Request.Identity),
                .Lease = std::move(Request.Lease),
                .Metadata = Request.Metadata,
                .InitialUploadBytes = Offset};
            co_return co_await Relay->Run(std::move(RelayRequest));
        }

        auto ReportDatagramTraffic(
            const std::shared_ptr<Prism::Foundation::FlowSink>& Traffic,
            const DatagramSessionReport& Report) noexcept
            -> void
        {
            try
            {
                Prism::Foundation::TrafficObservation Observation{
                    Traffic,
                    Prism::Foundation::TrafficEvent{
                        .Generation = Report.Metadata.TaskIdentity.Generation,
                        .Worker = Report.Metadata.TaskIdentity.WorkerId,
                        .Session = Report.Metadata.TaskIdentity.SessionId,
                        .Stream = Report.Metadata.TaskIdentity.StreamId,
                        .Task = Report.Metadata.TaskIdentity.TaskId,
                        .Account = Report.AccountId}};
                if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
                {
                    Observation.Transfer(Report.UploadedBytes,
                        Prism::Foundation::TrafficObservation::Direction::Upload);
                    Observation.Transfer(Report.DownloadedBytes,
                        Prism::Foundation::TrafficObservation::Direction::Download);
                }
                else
                {
                    Observation.Complete(Report.Failure);
                }
            }
            catch (...)
            {
            }
        }
    }

    [[nodiscard]] auto BindServices(Prism::Contract::QuicBindingServices Services)
        -> AdmissionServices
    {
        AdmissionServices Result;
        Result.Dial = [Egress = Services.Streams](DialRequest Request)
            -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
        {
            co_return co_await Egress->Connect(std::move(Request.Target));
        };
        Result.RelayStream = [Relay = Services.Relay, Traffic = Services.Traffic](
            StreamRelayRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await RelayPrepared(Relay, Traffic, std::move(Request));
        };
        Result.Associations = std::move(Services.Associations);
        Result.AssociationExecutors = std::move(Services.AssociationExecutors);
        Result.ReportDatagram = [Traffic = Services.Traffic](DatagramSessionReport Report)
        {
            ReportDatagramTraffic(Traffic, Report);
        };
        return Result;
    }

} // namespace Prism::Hysteria2
