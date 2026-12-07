/**
 * @file SvcHelp.hpp
 * @brief SvcTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicGateway.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Protocols/Proxy/Socks5/Binding.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Protocols/Proxy/Trojan/Admission.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Exchange.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Packet.hpp>
#include <Prism/Protocols/Proxy/Trojan/Types.hpp>
#include <Prism/Protocols/Proxy/Vless/Admission.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Proxy/Vmess/Admission.hpp>
#include <Prism/Protocols/Proxy/Vmess/PacketSession.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Network = Prism::Network;
    namespace Runtime = Prism::Runtime;
    namespace Socks5 = Prism::Socks5;
    namespace Trojan = Prism::Trojan;
    namespace Vless = Prism::Vless;
    namespace Vmess = Prism::Vmess;
    using Udp = Net::ip::udp;
    using Tcp = Net::ip::tcp;
    using Prism::Error;
    using Prism::MockTrans;
    using Prism::SharedIoTransport;
    using Prism::Testing::MakeUuid;
    using Prism::Testing::RunCoro;
    using Prism::Testing::TrafficRecorder;
    using Prism::Testing::UdpEchoServer;

    /**
     * @brief 接收一个 UDP 数据报并尝试向来源回送。
     * @param Socket 非空套接字的共享句柄引用；调用方须保持该引用有效至协程结束。
     * @return 等待接收及可能的回送尝试结束；I/O 错误不向调用方交付。
     */
    auto UdpEchoOnce(const std::shared_ptr<Udp::socket>& Socket)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 65535> Payload{};
        Udp::endpoint Peer;
        boost::system::error_code ErrorCode;
        const auto Size = co_await Socket->async_receive_from(Net::buffer(Payload), Peer,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            co_return;
        }
        co_await Socket->async_send_to(Net::buffer(Payload.data(), Size), Peer,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        co_return;
    }

} // namespace
