/**
 * @file ServiceBind.cpp
 * @brief TUIC wire 请求到 owning network services 的转换。
 */
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/Types.hpp>
#include <Prism/Protocols/Proxy/Tuic/Types.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Tuic
{
    namespace Net = boost::asio;

    namespace
    {
        /**
         * @brief 将 TUIC 地址转换为网络转发目标。
         * @param Input 包含地址类型、主机和端口的协议地址。
         * @return 成功返回转发目标；地址类型或主机无效时返回错误。
         */
        [[nodiscard]] auto ToNetworkTarget(const Address& Input)
            -> std::expected<Prism::Network::Target, Prism::Fault::Failure>
        {
            return Prism::Protocol::Common::ToNetworkTarget<Prism::Network::HostEncoding::Ipv6Text>(Input);
        }

        /**
         * @brief 转换目标并运行流中继。
         * @param Relay 借用的中继句柄，须保持有效至协程结束。
         * @param Request 按值持有的连接、请求和账户信息。
         * @return 等待中继结束；成功无值，转换或中继失败时返回错误。
         * @note 目标转换失败时请求关闭入站和出站载体。
         */
        [[nodiscard]] auto RelayPrepared(const std::shared_ptr<Prism::Contract::StreamRelay>& Relay,
            StreamRelayRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            auto Target = ToNetworkTarget(Request.Request.dst);
            if (!Target)
            {
                if (Request.Inbound)
                {
                    (void)Request.Inbound->Close();
                }
                if (Request.Outbound)
                {
                    (void)Request.Outbound->Close();
                }
                co_return std::unexpected(Target.error());
            }
            Prism::Contract::StreamRelayRequest RelayRequest{.Inbound = std::move(Request.Inbound),
                .Outbound = std::move(Request.Outbound),
                .Target = std::move(*Target),
                .AccountId = Request.AccountId,
                .Identity = std::move(Request.Identity),
                .Lease = std::move(Request.Lease),
                .Metadata = Request.Metadata,
                .Protocol = Prism::Contract::ProtocolType::Tuic};
            co_return co_await Relay->Run(std::move(RelayRequest));
        }

        /**
         * @brief 尝试上报包字节数或结束事件，并忽略上报异常。
         * @param Traffic 接收流量事件的共享句柄。
         * @param Report 当前包事件和会话身份。
         */
        auto ReportDatagramTraffic(const std::shared_ptr<Prism::Foundation::FlowSink>& Traffic,
            const DatagramSessionReport& Report) noexcept
            -> void
        {
            if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed &&
                Report.DatagramCount == 0U &&
                Report.DroppedDatagrams == 0U && Report.UploadedBytes == 0U && Report.DownloadedBytes == 0U &&
                Prism::Protocols::DatagramFailure::IsIdleClose(Report.Failure))
            {
                return;
            }
            try
            {
                Prism::Foundation::TrafficObservation Observation{Traffic,
                    Prism::Foundation::TrafficEvent{.Generation = Report.Metadata.TaskIdentity.Generation,
                        .Worker = Report.Metadata.TaskIdentity.WorkerId,
                        .Session = Report.Metadata.TaskIdentity.SessionId,
                        .Stream = Report.Metadata.TaskIdentity.StreamId,
                        .Task = Report.Metadata.TaskIdentity.TaskId,
                        .Account = Report.AccountId,
                        .Protocol = static_cast<std::uint64_t>(Prism::Contract::ProtocolType::Tuic),
                        .Ingress = 1U,
                        .Transport = Prism::Foundation::TrafficTransport::Quic,
                        .PayloadLayer = Prism::Foundation::TrafficPayloadLayer::Datagram}};
                if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
                {
                    Observation.Transfer(Report.UploadedBytes,
                        Prism::Foundation::TrafficObservation::Direction::Upload);
                    Observation.Transfer(Report.DownloadedBytes,
                        Prism::Foundation::TrafficObservation::Direction::Download);
                }
                else
                {
                    auto TerminalFailure = Report.Failure;
                    if (Report.DroppedDatagrams == 0U &&
                        Prism::Protocols::DatagramFailure::IsIdleClose(TerminalFailure))
                    {
                        TerminalFailure = {};
                    }
                    Observation.Complete(TerminalFailure);
                }
            }
            catch (...)
            {
            }
        }

        /**
         * @brief 为结束事件记录包会话摘要。
         * @tparam Trace 诊断输出使用的跟踪类型。
         * @param TraceValue 跟踪目标。
         * @param Source 会话来源地址文本。
         * @param Report 包事件和统计信息。
         */
        template <class Trace>
        auto ReportDatagramSessionSummary(const Trace& TraceValue, const std::string& Source,
            const DatagramSessionReport& Report)
            -> void
        {
            if (Report.Kind != Prism::Foundation::TrafficEventKind::Completed)
            {
                return;
            }
            (void)Prism::Diagnose::Trace(TraceValue,
                "UdpSessionSummary SourceIp={} Datagrams={} UpBytes={} DownBytes={} Dropped={} Failure={}",
                Source, Report.DatagramCount, Report.UploadedBytes, Report.DownloadedBytes,
                Report.DroppedDatagrams, static_cast<int>(Report.Failure.Code));
        }
    } // namespace

    [[nodiscard]] auto BindServices(Prism::Contract::QuicBindingServices Services, std::string SourceIp)
        -> AdmissionServices
    {
        AdmissionServices Result;
        Result.Dial = [Egress = Services.Streams](DialRequest Request)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            auto Target = ToNetworkTarget(Request.Target);
            if (!Target)
            {
                co_return std::unexpected(Target.error());
            }
            co_return co_await Egress->Connect(std::move(*Target));
        };
        Result.RelayStream =
            [Relay = Services.Relay](
                StreamRelayRequest Request) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        { co_return co_await RelayPrepared(Relay, std::move(Request)); };
        Result.ReportStreamFailure = [Trace = Services.Trace](StreamFailureReport Report)
        {
            (void)Prism::Diagnose::Trace(Trace,
                "TuicStreamFailure Session={} Stream={} Code={} NativeCategory={} NativeValue={}",
                Report.TaskIdentity.SessionId.Value(), Report.ConnectionStreamId,
                static_cast<int>(Report.Failure.Code), Report.Failure.Native.category().name(),
                Report.Failure.Native.value());
        };
        Result.Associations = std::move(Services.Associations);
        Result.AssociationExecutors = std::move(Services.AssociationExecutors);
        Result.ReportDatagramSession = [Traffic = Services.Traffic, Trace = Services.Trace,
                                           Source = std::move(SourceIp)](DatagramSessionReport Report)
        {
            ReportDatagramTraffic(Traffic, Report);
            ReportDatagramSessionSummary(Trace, Source, Report);
        };
        return Result;
    }

} // namespace Prism::Tuic
