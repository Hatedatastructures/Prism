/**
 * @file UdpEcho.cpp
 * @brief 外部 SS2022 UDP 基准使用的常驻回显目标。
 */

#include <boost/asio.hpp>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>

#include "UdpTrace.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Qpc = Prism::Testing::RawUdpQpcTrace;
    using Udp = Net::ip::udp;

    /**
     * @brief 将命令行端口解析为非零 UDP 端口。
     * @param Text 十进制端口文本。
     * @return 解析出的端口；文本无效或不在 1 至 65535 范围时抛出异常。
     */
    [[nodiscard]] auto ParsePort(std::string_view Text)
        -> std::uint16_t
    {
        std::uint64_t Value = 0;
        const auto Result = std::from_chars(Text.data(), Text.data() + Text.size(), Value);
        if (Result.ec != std::errc{} || Result.ptr != Text.data() + Text.size() || Value == 0 ||
            Value > std::numeric_limits<std::uint16_t>::max())
        {
            throw std::invalid_argument("invalid UDP echo target port");
        }
        return static_cast<std::uint16_t>(Value);
    }
} // namespace

auto main(int Argc, char* Argv[])
    -> int
{
    if (Argc != 2)
    {
        std::fprintf(stderr, "usage: %s <port>\n", Argv[0]);
        return 2;
    }
    try
    {
        const auto Port = ParsePort(Argv[1]);
        Net::io_context Io;
        Udp::socket Socket(Io, Udp::endpoint(Net::ip::address_v4::loopback(), Port));
        std::array<std::uint8_t, 65535> Buffer{};
        std::FILE* Trace = nullptr;
        if (const char* const TracePath = std::getenv("PRISM_T288_TARGET_TRACE_FILE");
            TracePath != nullptr && *TracePath != '\0')
        {
            Trace = std::fopen(TracePath, "wb");
        }
        std::printf("TARGET_READY port=%u\n", static_cast<unsigned>(Port));
        std::fflush(stdout);
        while (true)
        {
            Udp::endpoint Peer;
            const auto Bytes = Socket.receive_from(Net::buffer(Buffer), Peer);
            const auto Packet = std::span<std::uint8_t>(Buffer.data(), Bytes);
            auto TracedPacket = false;
            Qpc::TargetClock TraceClock{};
            if (Qpc::HasHeader(Packet))
            {
                const auto TargetReceive = Qpc::Now();
                const auto TargetSendStart = Qpc::Now();
                Qpc::WriteTargetHeader(Packet, TargetReceive, TargetSendStart);
                const auto Clock = Qpc::ReadTargetClock(Packet);
                TracedPacket = Clock.has_value();
                if (TracedPacket)
                {
                    TraceClock = *Clock;
                }
                if (Trace != nullptr)
                {
                    (void)std::fprintf(Trace,
                        "{\"schema\":\"PrismT363Ss2022UdpTrace/1\","
                        "\"kind\":\"target_receive\","
                        "\"sequence\":%llu,\"qpc_frequency\":%llu,"
                        "\"target_receive\":%llu,\"target_send_start\":%llu}\n",
                        static_cast<unsigned long long>(TraceClock.Sequence),
                        static_cast<unsigned long long>(Qpc::Frequency()),
                        static_cast<unsigned long long>(TraceClock.TargetReceive),
                        static_cast<unsigned long long>(TraceClock.TargetSendStart));
                    (void)std::fflush(Trace);
                }
            }
            boost::system::error_code SendError;
            Socket.send_to(Net::buffer(Buffer.data(), Bytes), Peer, 0, SendError);
            if (Trace != nullptr && TracedPacket)
            {
                if (SendError)
                {
                    (void)std::fprintf(Trace,
                        "{\"schema\":\"PrismT363Ss2022UdpTrace/1\","
                        "\"kind\":\"target_send_failed\","
                        "\"sequence\":%llu,\"qpc_frequency\":%llu,"
                        "\"target_send_complete\":%llu,\"error_value\":%d}\n",
                        static_cast<unsigned long long>(TraceClock.Sequence),
                        static_cast<unsigned long long>(Qpc::Frequency()),
                        static_cast<unsigned long long>(Qpc::Now()),
                        SendError.value());
                }
                else
                {
                    (void)std::fprintf(Trace,
                        "{\"schema\":\"PrismT363Ss2022UdpTrace/1\","
                        "\"kind\":\"target_send\","
                        "\"sequence\":%llu,\"qpc_frequency\":%llu,"
                        "\"target_send_complete\":%llu}\n",
                        static_cast<unsigned long long>(TraceClock.Sequence),
                        static_cast<unsigned long long>(Qpc::Frequency()),
                        static_cast<unsigned long long>(Qpc::Now()));
                }
                (void)std::fflush(Trace);
            }
            if (SendError)
            {
                throw boost::system::system_error(SendError);
            }
        }
    }
    catch (const std::exception& Error)
    {
        std::fprintf(stderr, "UDP_TARGET_FAILED reason=%s\n", Error.what());
        return 1;
    }
}
