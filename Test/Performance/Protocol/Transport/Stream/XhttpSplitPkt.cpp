/**
 * @file XhttpSplitPkt.cpp
 * @brief 测量内存流上 XHTTP Packet-up TLS/HTTP2 批量上传。
 */

#include "XhttpPktBench.hpp"

#include <TestSupport/Fixtures/Stream/MemStream.hpp>

#include <memory>
#include <utility>

namespace
{
    [[nodiscard]] auto MakeMemoryEndpointPair(Net::any_io_executor Executor)
        -> Net::awaitable<XhttpPktBench::TransportPair>
    {
        auto [Client, Server] = Prism::MakeMemoryPair(Executor);
        co_return XhttpPktBench::TransportPair{std::make_shared<Prism::MemStream>(std::move(Client)),
            std::make_shared<Prism::MemStream>(std::move(Server))};
    }
} // namespace

TEST(XhttpSplitPacketPerf, TlsHttp2PacketUpBulkUpload)
{
    XhttpPktBench::ExecuteBulkUploadSuite("PRISM_XHTTP_SPLIT_AFFINITY", "PRISM_XHTTP_SPLIT_PERF_OUTPUT",
        "XHTTP_SPLIT_PACKET_WARMUP", "XHTTP_SPLIT_PACKET_PERF",
        [](Net::any_io_executor Executor) { return MakeMemoryEndpointPair(Executor); },
        [](SSL::context&) {});
}
