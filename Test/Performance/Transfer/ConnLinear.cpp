/**
 * @file ConnLinear.cpp
 * @brief 比较 1、2、4 条 VMess 连接的总吞吐。
 * @details 每个线程独占事件循环和连接。
 */

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <thread>
#include <variant>
#include <vector>

#include <Prism/Transport/Reliable.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>

using Clock = std::chrono::steady_clock;
namespace Net = boost::asio;

namespace
{
    auto now_ns()
        -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
    }

    using VmessUuid = std::array<std::uint8_t, 16>;

    /** @brief 保存 VMess 基准服务端的监听器、传输规模和身份。 */
    struct VmessServerRequest final
    {
        Net::ip::tcp::acceptor &Acceptor;
        std::size_t Total{0};
        std::size_t Block{0};
        VmessUuid Uuid{};
    };

    /** @brief 保存 VMess 基准客户端的目标、传输参数和完成状态。 */
    struct VmessClientRequest final
    {
        Net::io_context &IoContext;
        unsigned short Port{0};
        std::size_t Total{0};
        std::size_t Block{0};
        VmessUuid Uuid{};
        bool &Completed;
    };

    auto RunServer(VmessServerRequest Request)
        -> Net::awaitable<void>
    {
        Net::ip::tcp::socket Sock(Request.Acceptor.get_executor());
        co_await Request.Acceptor.async_accept(Sock, Net::use_awaitable);
        auto Ss = std::make_shared<Prism::Transport::Reliable>(std::move(Sock));
        Prism::Vmess::ServerConfig ServerConfig;
        ServerConfig.uuid = Request.Uuid;
        auto AcceptResult = co_await Prism::Vmess::AcceptSession(Ss, ServerConfig);
        Prism::Vmess::AcceptedConnection* Accepted = nullptr;
        if (AcceptResult)
        {
            Accepted = std::get_if<Prism::Vmess::AcceptedConnection>(&*AcceptResult);
        }
        if (!AcceptResult || !Accepted || !Accepted->Connection)
        {
            if (AcceptResult && std::holds_alternative<Prism::Vmess::AcceptedDatagram>(*AcceptResult))
            {
                auto Datagram = std::move(
                    std::get<Prism::Vmess::AcceptedDatagram>(*AcceptResult).Connection);
                auto Underlying = Datagram->Stream();
                (void)Datagram->Close();
                (void)Underlying->Close();
                (void)co_await Datagram->Activity()->Drain();
                (void)co_await Underlying->Activity()->Drain();
            }
            co_return;
        }
        auto Conn = std::move(Accepted->Connection);

        std::vector<std::uint8_t> Buffer(Request.Block);
        std::size_t Done = 0;
        while (Done < Request.Total)
        {
            const auto Window = std::span<std::byte>(
                reinterpret_cast<std::byte *>(Buffer.data()), Buffer.size());
            const auto Read = co_await Conn->ReadSome(Window);
            if (Read.Bytes > Window.size())
            {
                break;
            }
            Done += Read.Bytes;
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
        }
        (void)Conn->Close();
    }

    auto RunClient(VmessClientRequest Request)
        -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> Chunk(Request.Block, 0x5A);
        auto Ss = std::make_shared<Prism::Transport::Reliable>(Request.IoContext.get_executor());
        const auto Ec = co_await Ss->Connect(
            Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Request.Port));
        if (!Ec)
        {
            Request.Completed = false;
            Request.IoContext.stop();
            co_return;
        }

        Prism::Vmess::ClientConfig ClientConfig;
        ClientConfig.uuid = Request.Uuid;
        auto ConnectResult = co_await Prism::Vmess::Connect(Prism::Vmess::ConnectParameters{
            Ss, ClientConfig, Prism::Vmess::Address{Prism::Vmess::AddressType::Domain, "t.internal", 443}});
        if (!ConnectResult || !*ConnectResult)
        {
            Request.Completed = false;
            Request.IoContext.stop();
            co_return;
        }
        auto Conn = std::move(*ConnectResult);

        std::size_t Done = 0;
        while (Done < Request.Total)
        {
            const auto WriteSize = std::min(Chunk.size(), Request.Total - Done);
            const auto Window = std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Chunk.data()), WriteSize);
            std::size_t BlockWritten = 0;
            while (BlockWritten < WriteSize)
            {
                const auto Remaining = Window.subspan(BlockWritten);
                const auto Write = co_await Conn->WriteSome(Remaining);
                if (Write.Bytes > Remaining.size())
                {
                    Request.Completed = false;
                    break;
                }
                BlockWritten += Write.Bytes;
                Done += Write.Bytes;
                if (Write.Failure.Failed() || Write.Bytes == 0)
                {
                    Request.Completed = false;
                    break;
                }
            }
            if (!Request.Completed)
            {
                break;
            }
        }
        if (Done < Request.Total)
        {
            Request.Completed = false;
        }
        (void)Conn->Close();
    }

    /**
     * @brief 在独立事件循环中运行一个 VMess 连接。
     * @param Total 预期写入的总字节数。
     * @param Block 每次写入的最大块大小。
     * @return 客户端完成标志的最终值。
     * @note 客户端完成回调丢弃异常，返回值不能证明服务端完整处理。
     */
    auto RunOneConnection(const std::size_t Total, const std::size_t Block)
        -> bool
    {
        Net::io_context Ioc;
        Net::ip::tcp::acceptor Acceptor(
            Ioc,
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto Port = Acceptor.local_endpoint().port();
        const VmessUuid Uuid{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                             0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
        bool Completed = true; // 数据面完成标志（false = 断链/未写完，门禁 FAIL）

        Net::co_spawn(Ioc, RunServer(VmessServerRequest{Acceptor, Total, Block, Uuid}), Net::detached);
        Net::co_spawn(Ioc, RunClient(VmessClientRequest{Ioc, Port, Total, Block, Uuid, Completed}),
                      [&](std::exception_ptr) { Ioc.stop(); });
        Ioc.run();
        return Completed;
    }

    auto RunThreadConnection(const std::size_t Total, const std::size_t Lane,
                             std::vector<std::uint8_t> &Results)
        -> void
    {
        std::uint8_t Result;
        if (RunOneConnection(Total, 65535))
        {
            Result = 1U;
        }
        else
        {
            Result = 0U;
        }
        Results[Lane] = Result;
    }
} // namespace

int main()
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    constexpr std::size_t kTotal = 256ULL * 1024 * 1024; // 总数据固定

    for (const auto threads : {1, 2, 4})
    {
        const auto per = kTotal / threads;
        const auto t0 = now_ns();
        std::vector<std::thread> ts;
        // vector<bool> 使用位代理存储；不同线程写不同下标仍可能争用同一字，改用字节数组。
        std::vector<std::uint8_t> Ok(threads, 0);
        for (int t = 0; t < threads; ++t)
        {
            ts.emplace_back(RunThreadConnection, per, static_cast<std::size_t>(t), std::ref(Ok));
        }
        for (auto &th : ts)
        {
            th.join();
        }
        const auto dt = now_ns() - t0;
        const double MiBPerSecond = (kTotal / 1024.0 / 1024.0) / (dt / 1e9);
        std::printf("vmess %d 连接并行（每连接 %6.1f MiB）: %7.2f ms  => %8.1f MiB/s  %8.1f Mbps 总\n", threads,
                    per / 1024.0 / 1024.0, dt / 1e6, MiBPerSecond,
                    MiBPerSecond * (8.0 * 1024.0 * 1024.0 / 1'000'000.0));
        if (std::any_of(Ok.begin(), Ok.end(), [](std::uint8_t b) { return b == 0; }) || MiBPerSecond < 50.0)
        {
            std::printf("FAIL threads=%d: 有连接数据面未完成或总吞吐 %.1f MiB/s 过低\n", threads, MiBPerSecond);
            return 1;
        }
    }
    std::printf("MultiConnLinear: ALL PASS\n");
    return 0;
}
