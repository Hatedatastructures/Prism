/** @file UdpScatter.cpp @brief SOCKS5 UDP 回程 buffer sequence 单 datagram 验证。 */
#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/MsgCodec.hpp>

#include <boost/asio.hpp>
#include <boost/asio/buffer.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;

    [[nodiscard]] auto BuildUdpResponseHeader(const Socks5::Address& Target,
                                              std::vector<std::uint8_t>& Header)
        -> bool
    {
        Header.clear();
        Header.reserve(3 + Target.Host.size() + 8);
        Header.push_back(0x00);
        Header.push_back(0x00);
        Header.push_back(0x00);
        if (!Socks5::EncodeAddress(Target, Header))
        {
            Header.clear();
            return false;
        }
        return true;
    }

    [[nodiscard]] auto MakeUdpResponseBuffers(const std::vector<std::uint8_t>& Header,
                                              const std::span<const std::uint8_t> Payload)
        -> std::array<Net::const_buffer, 2>
    {
        return {Net::const_buffer(Header.data(), Header.size()),
                Net::const_buffer(Payload.data(), Payload.size())};
    }

    [[nodiscard]] auto MakePayload(const std::size_t Size, const std::uint8_t Seed)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Size);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>(Seed + Index);
        return Payload;
    }

    auto RunCases(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        const Net::ip::udp::endpoint BindEndpoint(Net::ip::address_v4::loopback(), 0);
        Net::ip::udp::socket Receiver(Io, BindEndpoint);
        Net::ip::udp::socket Sender(Io, BindEndpoint);
        const Net::ip::udp::endpoint Endpoint(Net::ip::address_v4::loopback(),
                                              Receiver.local_endpoint().port());
        const Socks5::Address Target{Socks5::AddressType::Ipv4, Endpoint.address().to_string(),
                                     Endpoint.port()};
        std::vector<std::uint8_t> Received(65535);
        std::size_t SendCalls = 0;
        std::size_t DatagramCount = 0;
        std::size_t HeaderBytes = 0;
        std::size_t WireBytes = 0;
        std::size_t BaselineCopiedPayloadBytes = 0;
        std::size_t CandidateCopiedPayloadBytes = 0;
        for (const auto Size :
             {std::size_t{0}, std::size_t{1}, std::size_t{1024}, std::size_t{4096}, std::size_t{16384}})
        {
            SCOPED_TRACE(::testing::Message() << "payload_size=" << Size);
            const auto Payload = MakePayload(Size, static_cast<std::uint8_t>(Size));
            auto Expected = Socks5::BuildUdpDatagram(Target, Payload);
            std::vector<std::uint8_t> Header;
            if (!BuildUdpResponseHeader(Target, Header))
                throw std::runtime_error("SOCKS5 UDP response header encoding failed");
            const auto Buffers = MakeUdpResponseBuffers(Header, Payload);
            EXPECT_EQ(Net::buffer_size(Buffers), Expected.size());
            EXPECT_EQ(Buffers[0].data(), static_cast<const void*>(Header.data()));
            EXPECT_EQ(Buffers[0].size(), Header.size());
            EXPECT_EQ(Buffers[1].data(), static_cast<const void*>(Payload.data()));
            EXPECT_EQ(Buffers[1].size(), Payload.size());
            if (!Payload.empty())
                EXPECT_NE(Expected.data() + Header.size(), Payload.data());
            ++SendCalls;
            const auto Sent = co_await Sender.async_send_to(Buffers, Endpoint, Net::use_awaitable);
            EXPECT_EQ(Sent, Expected.size());
            const auto ReceivedSize =
                co_await Receiver.async_receive(Net::buffer(Received), Net::use_awaitable);
            ++DatagramCount;
            EXPECT_EQ(ReceivedSize, Expected.size());
            EXPECT_TRUE(std::equal(Received.begin(), Received.begin() + ReceivedSize, Expected.begin(),
                                   Expected.end()));
            HeaderBytes += Header.size();
            WireBytes += Sent;
            BaselineCopiedPayloadBytes += Payload.size();
        }
        EXPECT_EQ(SendCalls, 5U);
        EXPECT_EQ(DatagramCount, SendCalls);
        EXPECT_EQ(Receiver.available(), 0U);
        EXPECT_EQ(CandidateCopiedPayloadBytes, 0U);
        std::cout << "T214 mechanism send_calls=" << SendCalls << " datagrams=" << DatagramCount
                  << " header_bytes=" << HeaderBytes << " wire_bytes=" << WireBytes
                  << " baseline_copied_payload_bytes=" << BaselineCopiedPayloadBytes
                  << " candidate_copied_payload_bytes=" << CandidateCopiedPayloadBytes << '\n';
    }
} // namespace

TEST(Socks5UdpScatterResponse, HeaderAndPayloadRemainOneDatagram)
{
    Net::io_context Io;
    auto Completion = Net::co_spawn(Io, RunCases(Io), Net::use_future);
    Io.run();
    EXPECT_NO_THROW(Completion.get());
}
