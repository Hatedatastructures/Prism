/**
 * @file MuxPerf.cpp
 * @brief 比较 Smux 和 Yamux 的传输性能。
 * @details 校验 100 MiB 传输并测量吞吐和回环延迟。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <latch>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <malloc.h>
#include <psapi.h>
#endif

#include <TestSupport/Benchmark/Bench.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <gtest/gtest.h>
#include <TestSupport/Benchmark/PerfAlloc.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Smux = Prism::Mux::Smux;
    namespace Yamux = Prism::Mux::Yamux;
    using Prism::BenchOptions;
    using Prism::BenchPrismThroughput;
    using Prism::BenchReport;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    template <typename A>
    auto RunCoro(
        Net::io_context &IoContext,
        A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto Completion = [&](std::exception_ptr Error) -> void
        {
            Exception = Error;
            IoContext.stop();
        };
        Net::co_spawn(IoContext, std::move(Coroutine), std::move(Completion));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    [[nodiscard]] auto Fnv1a64(std::span<const std::uint8_t> Data)
        -> std::uint64_t
    {
        std::uint64_t Hash = 14695981039346656037ULL;
        for (const auto Byte : Data)
        {
            Hash ^= Byte;
            Hash *= 1099511628211ULL;
        }
        return Hash;
    }

    template <typename ServerType>
    auto RunTransferServer(ServerType &Server, CompletionChannel &ServerDone)
        -> Net::awaitable<void>
    {
        constexpr std::size_t TotalBytes = 100 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        auto Stream = co_await Server.AcceptStream();
        if (!Stream)
        {
            EXPECT_TRUE(false) << "Accept Failed";
            (void)ServerDone.try_send(boost::system::error_code{});
            co_return;
        }
        std::array<std::byte, BlockSize> Buffer{};
        std::size_t Received = 0;
        while (Received < TotalBytes)
        {
            std::error_code ErrorCode;
            const auto Read = co_await Stream->ReadSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Read.Failure);
            const auto ReadSize = Read.Bytes;
            if (ErrorCode || ReadSize == 0)
            {
                break;
            }
            Received += ReadSize;
        }
        EXPECT_EQ(Received, TotalBytes);
        (void)Stream->Close();
        (void)ServerDone.try_send(boost::system::error_code{});
    }

    template <typename ClientType, typename ServerType>
    auto RunTransferSession(Net::io_context &IoContext, ClientType &Client,
                            ServerType &Server)
        -> Net::awaitable<void>
    {
        constexpr std::size_t TotalBytes = 100 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        CompletionChannel ServerDone(IoContext.get_executor(), 1);
        Net::co_spawn(IoContext.get_executor(), RunTransferServer(Server, ServerDone),
                      Net::detached);

        auto Stream = co_await Client.OpenStream();
        if (!Stream)
        {
            EXPECT_TRUE(false) << "Open Failed";
            co_return;
        }
        std::vector<std::uint8_t> Payload(BlockSize, 0x2A);
        std::size_t Sent = 0;
        std::size_t BlockIndex = 0;
        while (Sent < TotalBytes)
        {
            const auto ChunkSize = std::min(BlockSize, TotalBytes - Sent);
            std::error_code ErrorCode;
            const auto PayloadBuffer = std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), ChunkSize);
            const auto Write = co_await Stream->WriteSome(PayloadBuffer);
            ErrorCode = Prism::Fault::ToNative(Write.Failure);
            const auto Written = Write.Bytes;
            if (ErrorCode || Written == 0)
            {
                break;
            }
            Sent += Written;
            if ((++BlockIndex & 0x0F) == 0)
            {
                // 让出调度：MemStream 写同步完成，不 yield 会饿死对端协程
                co_await Net::post(IoContext.get_executor(), Net::use_awaitable);
            }
        }
        EXPECT_EQ(Sent, TotalBytes);
        if (Sent == TotalBytes)
        {
            co_await ServerDone.async_receive(Net::use_awaitable);
        }
        (void)Stream->Close();
        if (const auto Session = Client.Session())
        {
            co_await Session->Close();
        }
        if (const auto Session = Server.Session())
        {
            co_await Session->Close();
        }
    }

    /**
     * @brief 校验客户端写入和服务端读取的 100 MiB 字节数。
     * @tparam ClientType 客户端类型。
     * @tparam ServerType 服务端类型。
     * @param IoContext 驱动传输的事件循环。
     * @param Client 已构造的客户端。
     * @param Server 已构造的服务端。
     */
    template <typename ClientType, typename ServerType>
    auto RunTransfer(Net::io_context &IoContext, ClientType &Client, ServerType &Server)
        -> void
    {
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        ASSERT_TRUE(Client.Connect(std::make_shared<MemStream>(std::move(ClientMemory))));
        ASSERT_TRUE(Server.Accept(std::make_shared<MemStream>(std::move(ServerMemory))));
        RunCoro(IoContext, RunTransferSession(IoContext, Client, Server));
    }

    /**
     * @brief 借用吞吐和延迟基准所需的端点与事件循环。
     * @tparam ClientType 客户端类型。
     * @tparam ServerType 服务端类型。
     * @note 借用对象须保持至基准协程及报告结束。
     */
    template <typename ClientType, typename ServerType>
    struct BenchRequest
    {
        Net::io_context &IoContext;
        ClientType &Client;
        ServerType &Server;
        /** @brief 输出名称，须在运行和报告期间有效。 */
        const char *Name;
    };

    template <typename ServerType>
    auto RunBenchServer(ServerType &Server, CompletionChannel &ServerDone)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Server.AcceptStream();
        if (!Stream)
        {
            (void)ServerDone.try_send(boost::system::error_code{});
            co_return;
        }
        std::array<std::byte, 128 * 1024> Buffer{};
        while (true)
        {
            std::error_code ErrorCode;
            const auto Read = co_await Stream->ReadSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Read.Failure);
            const auto ReadSize = Read.Bytes;
            if (ErrorCode || ReadSize == 0)
            {
                break;
            }
            const auto Response = std::span<const std::byte>(Buffer.data(), ReadSize);
            ErrorCode.clear();
            const auto Write = co_await Stream->WriteSome(Response);
            ErrorCode = Prism::Fault::ToNative(Write.Failure);
        }
        (void)Stream->Close();
        (void)ServerDone.try_send(boost::system::error_code{});
    }

    template <typename ClientType, typename ServerType>
    auto RunBenchSession(BenchRequest<ClientType, ServerType> Request,
                         BenchReport &Report)
        -> Net::awaitable<void>
    {
        CompletionChannel ServerDone(Request.IoContext.get_executor(), 1);
        Net::co_spawn(Request.IoContext.get_executor(), RunBenchServer(Request.Server, ServerDone),
                      Net::detached);

        auto Stream = co_await Request.Client.OpenStream();
        if (!Stream)
        {
            co_return;
        }
        BenchOptions Options;
        Options.Total = 64 * 1024 * 1024;
        Options.Block = 64 * 1024;
        const auto Measured = co_await BenchPrismThroughput(*Stream, *Stream, Options);
        Report = Measured.Report;
        EXPECT_FALSE(Measured.Failure.Failed());
        EXPECT_EQ(Measured.BytesWritten, Options.Total);
        EXPECT_EQ(Measured.BytesRead, Options.Total);
        (void)Stream->Close();
        const auto ClientClose = Request.Client.Close();
        EXPECT_TRUE(ClientClose);
        if (Request.Server.Session())
        {
            co_await Request.Server.Session()->Close();
        }
        const auto ClientDrained = co_await Request.Client.Session()->Close();
        EXPECT_TRUE(ClientDrained);
        co_await ServerDone.async_receive(Net::use_awaitable);
    }

    template <typename ClientType, typename ServerType>
    auto RunBench(BenchRequest<ClientType, ServerType> Request)
        -> void
    {
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(Request.IoContext.get_executor());
        ASSERT_TRUE(Request.Client.Connect(std::make_shared<MemStream>(std::move(ClientMemory))));
        ASSERT_TRUE(Request.Server.Accept(std::make_shared<MemStream>(std::move(ServerMemory))));

        BenchReport Report{};
        RunCoro(Request.IoContext, RunBenchSession(Request, Report));

        std::printf("%s throughput: %.1f Mbps (%.1f MiB/s) | latency(ms): "
                    "avg %.3f p50 %.3f p95 %.3f p99 %.3f (min %.3f "
                    "max %.3f) samples=%zu\n",
                    Request.Name, Report.MegabitsPerSecond(), Report.MiBPerSecond,
                    Report.LatencyAvg, Report.LatencyP50, Report.LatencyP95,
                    Report.LatencyP99, Report.LatencyMin, Report.LatencyMax, Report.Samples);
    }

    TEST(MuxPerf, SmuxTransfer100MB)
    {
        Net::io_context IoContext;
        Smux::Client Client;
        Smux::Server Server;
        RunTransfer(IoContext, Client, Server);
    }

    TEST(MuxPerf, YamuxTransfer100MB)
    {
        Net::io_context IoContext;
        Yamux::Client Client;
        Yamux::Server Server;
        RunTransfer(IoContext, Client, Server);
    }

    TEST(MuxPerf, SmuxThroughputLatency)
    {
        Net::io_context IoContext;
        Smux::Client Client;
        Smux::Server Server;
        RunBench(BenchRequest<decltype(Client), decltype(Server)>{IoContext, Client, Server, "smux "});
    }

    TEST(MuxPerf, YamuxThroughputLatency)
    {
        Net::io_context IoContext;
        Yamux::Client Client;
        Yamux::Server Server;
        RunBench(BenchRequest<decltype(Client), decltype(Server)>{IoContext, Client, Server, "yamux"});
    }

} // namespace
