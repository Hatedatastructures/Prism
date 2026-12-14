/**
 * @file XhttpSocketPkt.cpp
 * @brief 测量真实回环 TCP/TLS/HTTP2 上的 XHTTP Packet-up 批量上传。
 */

#include "XhttpPktBench.hpp"

#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <cstring>

namespace
{
    [[nodiscard]] auto MakeTcpPair(Net::any_io_executor Executor)
        -> Net::awaitable<XhttpPktBench::TransportPair>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        Client.set_option(Net::ip::tcp::no_delay(true));
        Server.set_option(Net::ip::tcp::no_delay(true));
        co_return XhttpPktBench::TransportPair{Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    auto SelectH2(::SSL*, const unsigned char** Output, unsigned char* OutputLength,
        const unsigned char* Input, const unsigned int InputLength, void*)
        -> int
    {
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        for (unsigned int Offset = 0; Offset + H2[0] < InputLength; Offset += Input[Offset] + 1U)
        {
            if (Input[Offset] == H2[0] && std::memcmp(Input + Offset + 1U, H2 + 1U, H2[0]) == 0)
            {
                *Output = Input + Offset + 1U;
                *OutputLength = H2[0];
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_NOACK;
    }
} // namespace

TEST(XhttpSplitPacketSocketPerf, TlsTcpHttp2PacketUpBulkUpload)
{
    XhttpPktBench::ExecuteBulkUploadSuite("PRISM_XHTTP_PACKET_SOCKET_AFFINITY",
        "PRISM_XHTTP_PACKET_SOCKET_PERF_OUTPUT", "XHTTP_SPLIT_PACKET_SOCKET_WARMUP",
        "XHTTP_SPLIT_PACKET_SOCKET_PERF",
        [](Net::any_io_executor Executor) { return MakeTcpPair(Executor); },
        [](SSL::context& ServerContext)
        { SSL_CTX_set_alpn_select_cb(ServerContext.native_handle(), SelectH2, nullptr); });
}
