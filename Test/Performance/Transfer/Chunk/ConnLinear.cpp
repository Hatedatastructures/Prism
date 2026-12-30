/**
 * @file ConnLinear.cpp
 * @brief 比较 1、2、4 条真实 VMess 连接的端到端吞吐。
 */
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <exception>
#include <span>
#include <string_view>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Clock = std::chrono::steady_clock;
    constexpr std::size_t Block = 65535;
    constexpr std::array<std::uint8_t, 16> Uuid{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};

    struct Peer final
    {
        std::shared_ptr<Prism::Transport::Reliable> Socket;
        Prism::SharedIoTransport Carrier{Socket};
        std::size_t Bytes{};
    };

    struct Receipt final
    {
        std::size_t Sent{};
        std::size_t Received{};
        bool HalfClosed{};
        bool SawEof{};
        bool Retired{};

        [[nodiscard]] auto Complete(const std::size_t Expected) const noexcept
            -> bool
        {
            return HalfClosed && SawEof && Retired && Sent == Expected && Received == Expected;
        }
    };

    auto Receive(Tcp::acceptor& Listener, Peer& Server)
        -> Net::awaitable<bool>
    {
        co_await Listener.async_accept(Server.Socket->NativeSocket(), Net::use_awaitable);
        Prism::Vmess::ServerConfig Config{.uuid = Uuid, .EnableUdp = false, .EnableMux = false};
        auto Session = co_await Prism::Vmess::AcceptSession(Server.Socket, Config);
        if (!Session)
            co_return false;
        auto* Stream = std::get_if<Prism::Vmess::AcceptedConnection>(&*Session);
        if (!Stream || !Stream->Connection)
            co_return false;
        Server.Carrier = std::move(Stream->Connection);
        std::vector<std::byte> Buffer(Block);
        for (;;)
        {
            const auto Read = co_await Server.Carrier->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size())
                co_return false;
            Server.Bytes += Read.Bytes;
            if (Read.Failure.Failed() || Read.Bytes == 0)
                co_return Read.Failure.Code == Prism::Fault::Code::Eof;
        }
    }

    auto Send(const Tcp::endpoint Endpoint, Peer& Client, const std::size_t Total)
        -> Net::awaitable<bool>
    {
        if (!(co_await Client.Socket->Connect(Endpoint)))
            co_return false;
        const Prism::Vmess::ClientConfig Config{Uuid};
        const Prism::Vmess::Address Target{Prism::Vmess::AddressType::Domain, "t.internal", 443};
        auto Session = co_await Prism::Vmess::Connect({Client.Socket, Config, Target});
        if (!Session || !*Session)
            co_return false;
        Client.Carrier = std::move(*Session);
        const std::vector<std::byte> Chunk(Block, std::byte{0x5A});
        while (Client.Bytes < Total)
        {
            auto Pending = std::span(Chunk).first(std::min(Block, Total - Client.Bytes));
            while (!Pending.empty())
            {
                const auto Write = co_await Client.Carrier->WriteSome(Pending);
                if (Write.Bytes > Pending.size())
                    co_return false;
                Client.Bytes += Write.Bytes;
                if (Write.Failure.Failed() || Write.Bytes == 0)
                    co_return false;
                Pending = Pending.subspan(Write.Bytes);
            }
        }
        co_return (co_await Client.Carrier->WriteShutdown()).has_value();
    }

    auto Observe(Tcp::acceptor& Listener, Peer& Side, Net::awaitable<bool> Work)
        -> Net::awaitable<bool>
    {
        try
        {
            if (co_await std::move(Work))
                co_return true;
        }
        catch (const std::exception& Error)
        {
            std::fprintf(stderr, "VMess peer: %s\n", Error.what());
        }
        catch (...)
        {
            std::fputs("VMess peer: unexpected exception\n", stderr);
        }
        boost::system::error_code Ignored;
        Listener.close(Ignored);
        (void)Side.Socket->Close();
        co_return false;
    }

    auto Retire(const Peer& Side)
        -> Net::awaitable<bool>
    {
        const auto Closed = Side.Carrier->Close();
        const auto Active = Side.Carrier->Activity();
        const auto Drained = co_await Active->Drain();
        co_return Closed && Drained && Active->IsRetired() && !Side.Socket->IsOpen();
    }

    auto Transfer(Tcp::acceptor& Listener, const std::size_t Total, bool CloseListener)
        -> Net::awaitable<Receipt>
    {
        using namespace Net::experimental::awaitable_operators;
        const auto Endpoint = Listener.local_endpoint();
        Peer Server{std::make_shared<Prism::Transport::Reliable>(Listener.get_executor())};
        Peer Client{std::make_shared<Prism::Transport::Reliable>(Listener.get_executor())};
        if (CloseListener)
            Listener.close();
        const auto [SawEof, HalfClosed] = co_await (Observe(Listener, Server, Receive(Listener, Server)) &&
            Observe(Listener, Client, Send(Endpoint, Client, Total)));
        const auto ServerRetired = co_await Retire(Server);
        const auto ClientRetired = co_await Retire(Client);
        co_return Receipt{Client.Bytes, Server.Bytes, HalfClosed, SawEof, ServerRetired && ClientRetired};
    }

    auto RunConnection(const std::size_t Total, bool CloseListener = false)
        -> Receipt
    {
        Net::io_context Context;
        Tcp::acceptor Listener(Context, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Receipt Result;
        Net::co_spawn(Context, Transfer(Listener, Total, CloseListener),
            [&](std::exception_ptr Error, Receipt Value)
            {
                if (!Error)
                    Result = Value;
            });
        Context.run();
        return Result;
    }

    auto CheckDelivery()
        -> int
    {
        std::size_t Cases{};
        for (const std::size_t Expected : {1U, 16384U, 65535U, 65536U})
        {
            for (const auto Total : {Expected - 1, Expected, Expected + 1})
            {
                const auto Result = RunConnection(Total);
                if (!Result.Complete(Total) || Result.Complete(Expected) != (Total == Expected))
                {
                    std::fprintf(stderr,
                        "expected=%zu input=%zu sent=%zu received=%zu fin=%d eof=%d retired=%d\n", Expected,
                        Total, Result.Sent, Result.Received, Result.HalfClosed, Result.SawEof,
                        Result.Retired);
                    return 1;
                }
                ++Cases;
            }
        }
        const auto Failed = RunConnection(1, true);
        if (!Failed.Retired || Failed.SawEof || Failed.HalfClosed || Failed.Sent || Failed.Received)
            return 1;
        std::printf("VMess delivery: %zu size cases and closed listener passed\n", Cases);
        return 0;
    }
} // namespace

int main(int Argc, char** Argv)
{
    if (Argc == 2 && std::string_view(Argv[1]) == "--check-delivery")
        return CheckDelivery();
    constexpr std::size_t Total = 256ULL * 1024 * 1024;
    for (const auto Lanes : {1U, 2U, 4U})
    {
        const auto Per = Total / Lanes;
        std::vector<Receipt> Results(Lanes);
        const auto Start = Clock::now();
        {
            std::vector<std::jthread> Threads;
            for (auto& Result : Results)
                Threads.emplace_back([Per, &Result] { Result = RunConnection(Per); });
        }
        const auto Seconds = std::chrono::duration<double>(Clock::now() - Start).count();
        std::size_t Received{};
        for (const auto& Result : Results)
        {
            if (!Result.Complete(Per))
            {
                std::fprintf(stderr, "FAIL lanes=%u sent=%zu received=%zu fin=%d eof=%d retired=%d\n", Lanes,
                    Result.Sent, Result.Received, Result.HalfClosed, Result.SawEof, Result.Retired);
                return 1;
            }
            Received += Result.Received;
        }
        const double Rate = Received / (1024.0 * 1024.0) / Seconds;
        std::printf("vmess lanes=%u received=%zu elapsed=%.3f ms => %.1f MiB/s %.1f Mbps\n", Lanes, Received,
            Seconds * 1000.0, Rate, Rate * 8.388608);
        if (Rate < 50.0)
            return 1;
    }
    std::puts("MultiConnLinear: ALL PASS");
    return 0;
}
