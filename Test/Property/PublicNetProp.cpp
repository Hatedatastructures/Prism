/**
 * @file PublicNetProp.cpp
 * @brief 公网短请求高并发、长请求高并发与混合高负载尾延迟属性测试。
 */

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/TrackedResource.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Network/TrafficCounter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Foundation = Prism::Foundation;
    namespace Memory = Prism::Memory;
    namespace Runtime = Prism::Runtime;

    /** @brief 测试用最小代次生命周期实现。 */
    class StubGeneration final : public Foundation::GenerationLifetime
    {
    public:
        explicit StubGeneration(const std::uint64_t Value) noexcept : Id_{Value}
        {
        }

        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    /** @brief 计算排序分位值（单位毫秒）。 */
    [[nodiscard]] auto PercentileMs(std::vector<double> Samples, const double Ratio)
        -> double
    {
        if (Samples.empty())
        {
            return 0.0;
        }
        std::ranges::sort(Samples);
        const auto Index = static_cast<std::size_t>(Ratio * static_cast<double>(Samples.size() - 1U));
        return Samples[Index];
    }

    /** @brief 汇总高并发短请求客户端统计与延迟采样。 */
    struct ShortClientMetrics final
    {
        std::atomic<std::size_t> Succeeded{0U};
        std::atomic<std::size_t> NextRequest{0U};
        std::mutex LatencyMutex;
        std::vector<double> Latencies;
    };

    /** @brief 在本地回环 TCP 上执行一次 64 字节请求/回显短连接测量。 */
    auto RunShortTcpRequest(const Net::ip::tcp::endpoint ServerEndpoint, ShortClientMetrics& Metrics)
        -> Net::awaitable<void>
    {
        const auto Start = std::chrono::steady_clock::now();
        const auto Executor = co_await Net::this_coro::executor;
        Net::ip::tcp::socket Socket(Executor);
        boost::system::error_code Error;
        co_await Socket.async_connect(ServerEndpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return;
        }
        Socket.set_option(Net::ip::tcp::no_delay(true), Error);
        std::array<std::byte, 64> Request{};
        Request.fill(std::byte{0x42});
        std::array<std::byte, 64> Reply{};
        co_await Net::async_write(Socket, Net::buffer(Request), Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return;
        }
        co_await Net::async_read(Socket, Net::buffer(Reply), Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Reply != Request)
        {
            co_return;
        }
        const auto ElapsedMs =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - Start).count();
        {
            std::scoped_lock Lock(Metrics.LatencyMutex);
            Metrics.Latencies.push_back(ElapsedMs);
        }
        Metrics.Succeeded.fetch_add(1U, std::memory_order_relaxed);
    }

    /** @brief 服务端处理单条短请求并向 TrafficCnt 与 PMR 跟踪器上报。 */
    struct ShortServerContext final
    {
        std::shared_ptr<Foundation::IngressGuard> Guard;
        std::shared_ptr<Runtime::TrafficCnt> Traffic;
        Memory::TrackedResource* PmrTracker{nullptr};
        std::atomic<std::size_t> GuardRejects{0U};
        std::atomic<std::size_t> Handled{0U};
    };

    auto ServeShortConnection(Net::ip::tcp::socket Socket, Foundation::IngressLease Lease,
        ShortServerContext& Context, const std::size_t RequestIndex)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        Socket.set_option(Net::ip::tcp::no_delay(true), Error);
        Memory::String Scratch(Context.PmrTracker);
        Scratch.assign("short-req-pmr-track-payload-buffer");
        std::array<std::byte, 64> Buffer{};
        co_await Net::async_read(Socket, Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            co_await Net::async_write(Socket, Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Error));
        }
        const auto WorkerSlot = static_cast<std::uint64_t>((RequestIndex % 4U) + 1U);
        Foundation::TrafficObservation Obs(Context.Traffic,
            Foundation::TrafficEvent{.Generation = Prism::GenerationId{1},
                .Worker = Prism::WorkerId{WorkerSlot},
                .Session = Prism::SessionId{RequestIndex + 1U},
                .Protocol = 1U,
                .Ingress = 1U});
        Obs.Transfer(64U, Foundation::TrafficObservation::Direction::Upload);
        Obs.Transfer(64U, Foundation::TrafficObservation::Direction::Download);
        Obs.Complete({});
        Context.Handled.fetch_add(1U, std::memory_order_relaxed);
        Lease.Release();
    }

    auto AcceptShortLoop(Net::ip::tcp::acceptor& Acceptor, ShortServerContext& Context,
        const std::size_t TotalRequests)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0U; Index < TotalRequests; ++Index)
        {
            Net::ip::tcp::socket Peer(Executor);
            boost::system::error_code Error;
            co_await Acceptor.async_accept(Peer, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                break;
            }
            auto Admitted = Context.Guard->TryAdmit(Peer.remote_endpoint().address());
            if (!Admitted)
            {
                Context.GuardRejects.fetch_add(1U, std::memory_order_relaxed);
                continue;
            }
            Net::co_spawn(Executor, ServeShortConnection(std::move(Peer), std::move(*Admitted), Context, Index),
                Net::detached);
        }
    }

    auto RunShortClientWorker(const Net::ip::tcp::endpoint Endpoint, ShortClientMetrics& Metrics,
        const std::size_t TotalRequests)
        -> Net::awaitable<void>
    {
        while (Metrics.NextRequest.fetch_add(1U, std::memory_order_relaxed) < TotalRequests)
        {
            co_await RunShortTcpRequest(Endpoint, Metrics);
        }
    }

    auto ServeLongStream(Net::ip::tcp::socket Socket, Memory::BytePool& Pool,
        std::atomic<std::size_t>& Verified, const std::size_t BytesPerStream, const bool SlowConsumer)
        -> Net::awaitable<void>
    {
        constexpr std::size_t ChunkBytes = 32U * 1024U;
        auto Lease = Pool.TryAcquireCompact(ChunkBytes);
        std::vector<std::byte> Fallback;
        std::span<std::byte> Buffer;
        if (Lease)
        {
            Buffer = Lease->WritableBytes();
        }
        else
        {
            Fallback.resize(ChunkBytes);
            Buffer = Fallback;
        }
        std::size_t Received = 0U;
        while (Received < BytesPerStream)
        {
            const auto Want = (std::min)(Buffer.size(), BytesPerStream - Received);
            boost::system::error_code ReadError;
            const auto Got = co_await Socket.async_read_some(Net::buffer(Buffer.data(), Want),
                Net::redirect_error(Net::use_awaitable, ReadError));
            if (ReadError || Got == 0U)
            {
                co_return;
            }
            Received += Got;
            if (SlowConsumer)
            {
                Net::steady_timer Pause(Socket.get_executor(), std::chrono::milliseconds(1));
                boost::system::error_code TimerError;
                co_await Pause.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            }
        }
        Verified.fetch_add(1U, std::memory_order_relaxed);
    }

    auto AcceptLongLoop(Net::ip::tcp::acceptor& Acceptor, Memory::BytePool& Pool,
        std::atomic<std::size_t>& Verified, const std::size_t StreamCount, const std::size_t BytesPerStream,
        const std::size_t SlowCount)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            Net::ip::tcp::socket Peer(Executor);
            boost::system::error_code Error;
            co_await Acceptor.async_accept(Peer, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                break;
            }
            Net::co_spawn(Executor,
                ServeLongStream(std::move(Peer), Pool, Verified, BytesPerStream, Index < SlowCount),
                Net::detached);
        }
    }

    auto RunLongClientStream(const Net::ip::tcp::endpoint Endpoint, const std::vector<std::byte>& Payload,
        const std::size_t BytesPerStream, const bool RecordFast, std::mutex& Mutex,
        std::vector<double>& FastDurations, std::atomic<std::size_t>& Completed)
        -> Net::awaitable<void>
    {
        const auto StreamStart = std::chrono::steady_clock::now();
        const auto Executor = co_await Net::this_coro::executor;
        Net::ip::tcp::socket Socket(Executor);
        boost::system::error_code Error;
        co_await Socket.async_connect(Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return;
        }
        std::size_t Sent = 0U;
        while (Sent < BytesPerStream)
        {
            const auto Part = (std::min)(Payload.size(), BytesPerStream - Sent);
            co_await Net::async_write(Socket, Net::buffer(Payload.data(), Part),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return;
            }
            Sent += Part;
        }
        if (RecordFast)
        {
            const auto DurationMs =
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - StreamStart).count();
            std::scoped_lock Lock(Mutex);
            FastDurations.push_back(DurationMs);
        }
        Completed.fetch_add(1U, std::memory_order_relaxed);
    }

    auto ServeEchoOnce(Net::ip::tcp::socket Socket)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        Socket.set_option(Net::ip::tcp::no_delay(true), Error);
        std::array<std::byte, 64> Buffer{};
        co_await Net::async_read(Socket, Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            co_await Net::async_write(Socket, Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Error));
        }
    }

    auto AcceptEchoLoop(Net::ip::tcp::acceptor& Acceptor, const std::size_t Count)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0U; Index < Count; ++Index)
        {
            Net::ip::tcp::socket Peer(Executor);
            boost::system::error_code Error;
            co_await Acceptor.async_accept(Peer, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                break;
            }
            Net::co_spawn(Executor, ServeEchoOnce(std::move(Peer)), Net::detached);
        }
    }

    TEST(PublicNetPropertyTest, ShortRequestHighConcurrencyAndZeroDrops)
    {
        Net::io_context ServerIo;
        Net::io_context ClientIo;
        Net::ip::tcp::acceptor Acceptor(ServerIo, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Endpoint = Acceptor.local_endpoint();

        const auto Publication = std::make_shared<Runtime::GenPublish>();
        const auto Generation = std::make_shared<StubGeneration>(1U);
        auto Token = Publication->Prepare({}, Generation, {});
        ASSERT_TRUE(Token.has_value());
        ASSERT_TRUE(Publication->Publish(*Token).has_value());
        Memory::TrackedResource PmrTracker(std::pmr::new_delete_resource());
        ShortServerContext ServerCtx;
        ServerCtx.Guard = Foundation::IngressGuard::Create(Foundation::IngressGuardConfig{
            .MaxConcurrentPerIp = 1024U,
            .RatePerSecondPerIp = 500U,
            .BurstPerIp = 1000U,
            .AuthFailureThreshold = 30U,
        });
        ServerCtx.Traffic = std::make_shared<Runtime::TrafficCnt>(
            Runtime::TrafficCnt::Options{.Process = Prism::ProcessId{1},
                .Generation = Prism::GenerationId{1},
                .Publication = Publication,
                .Workers = 4U},
            ServerIo.get_executor());
        ServerCtx.PmrTracker = &PmrTracker;

        constexpr std::size_t TotalRequests = 512U;
        constexpr std::size_t Concurrency = 64U;
        Net::co_spawn(ServerIo, AcceptShortLoop(Acceptor, ServerCtx, TotalRequests), Net::detached);
        std::thread ServerThread([&ServerIo]() { ServerIo.run(); });

        ShortClientMetrics Metrics;
        Metrics.Latencies.reserve(TotalRequests);
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Worker = 0U; Worker < Concurrency; ++Worker)
        {
            Net::co_spawn(ClientIo, RunShortClientWorker(Endpoint, Metrics, TotalRequests), Net::detached);
        }
        std::vector<std::thread> ClientThreads;
        for (std::size_t ThreadIndex = 0U; ThreadIndex < 4U; ++ThreadIndex)
        {
            ClientThreads.emplace_back([&ClientIo]() { ClientIo.run(); });
        }
        for (auto& Thread : ClientThreads)
        {
            Thread.join();
        }
        const auto WallSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        ServerThread.join();

        ServerCtx.Traffic->Finish();
        const auto PmrStats = PmrTracker.Snapshot();
        const double Qps = static_cast<double>(TotalRequests) / (std::max)(WallSeconds, 1e-6);
        std::printf("[PublicNet ShortHighConc] req=%zu conc=%zu qps=%.1f p50=%.3fms p95=%.3fms p99=%.3fms "
                    "drops=%llu pmr_allocs=%llu\n",
            TotalRequests, Concurrency, Qps, PercentileMs(Metrics.Latencies, 0.50),
            PercentileMs(Metrics.Latencies, 0.95), PercentileMs(Metrics.Latencies, 0.99),
            static_cast<unsigned long long>(ServerCtx.Traffic->Dropped()),
            static_cast<unsigned long long>(PmrStats.AllocationCount));

        EXPECT_EQ(ServerCtx.GuardRejects.load(), 0U);
        EXPECT_EQ(Metrics.Succeeded.load(), TotalRequests);
        EXPECT_EQ(ServerCtx.Handled.load(), TotalRequests);
        EXPECT_EQ(ServerCtx.Traffic->Dropped(), 0U);
        EXPECT_GE(PmrStats.AllocationCount, TotalRequests);
        EXPECT_EQ(PmrStats.CurrentBytes, 0U);
    }

    TEST(PublicNetPropertyTest, LongRequestHighConcurrencyAndFairness)
    {
        constexpr std::size_t StreamCount = 32U;
        constexpr std::size_t BytesPerStream = 512U * 1024U;
        constexpr std::size_t ChunkBytes = 32U * 1024U;

        Memory::BytePoolOptions PoolOptions;
        PoolOptions.BlockSize = ChunkBytes;
        PoolOptions.InitialBlockCount = 16U;
        PoolOptions.GrowthBlockCount = 16U;
        PoolOptions.BlockCount = 128U;
        Memory::BytePool Pool(PoolOptions);

        Net::io_context Io;
        Net::ip::tcp::acceptor Acceptor(Io, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Endpoint = Acceptor.local_endpoint();
        std::atomic<std::size_t> Verified{0U};
        std::atomic<std::size_t> Completed{0U};
        std::mutex Mutex;
        std::vector<double> FastDurations;
        const std::vector<std::byte> Payload(ChunkBytes, std::byte{0xA5});

        Net::co_spawn(Io, AcceptLongLoop(Acceptor, Pool, Verified, StreamCount, BytesPerStream, 4U),
            Net::detached);
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            Net::co_spawn(Io,
                RunLongClientStream(Endpoint, Payload, BytesPerStream, Index >= 4U, Mutex, FastDurations,
                    Completed),
                Net::detached);
        }

        std::vector<std::thread> Threads;
        for (std::size_t ThreadIndex = 0U; ThreadIndex < 4U; ++ThreadIndex)
        {
            Threads.emplace_back([&Io]() { Io.run(); });
        }
        for (auto& Thread : Threads)
        {
            Thread.join();
        }
        const auto WallSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        const double TotalMiB = static_cast<double>(StreamCount * BytesPerStream) / (1024.0 * 1024.0);
        std::printf("[PublicNet LongHighConc] streams=%zu total_mib=%.1f throughput=%.1f MiB/s "
                    "fast_p50=%.2fms fast_p95=%.2fms pool_used=%zu\n",
            StreamCount, TotalMiB, TotalMiB / (std::max)(WallSeconds, 1e-6),
            PercentileMs(FastDurations, 0.50), PercentileMs(FastDurations, 0.95), Pool.UsedBytes());

        EXPECT_EQ(Completed.load(), StreamCount);
        EXPECT_EQ(Verified.load(), StreamCount);
        EXPECT_EQ(Pool.UsedBytes(), 0U);
    }

    TEST(PublicNetPropertyTest, MixedShortAndLongHighLoadTailLatency)
    {
        constexpr std::size_t BulkStreams = 16U;
        constexpr std::size_t BulkBytesPerStream = 512U * 1024U;
        constexpr std::size_t ShortRequests = 256U;
        constexpr std::size_t ShortConcurrency = 32U;

        Memory::BytePoolOptions PoolOptions;
        PoolOptions.BlockSize = 32U * 1024U;
        PoolOptions.InitialBlockCount = 16U;
        PoolOptions.GrowthBlockCount = 16U;
        PoolOptions.BlockCount = 64U;
        Memory::BytePool Pool(PoolOptions);

        Net::io_context Io;
        Net::ip::tcp::acceptor BulkAcceptor(Io, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Net::ip::tcp::acceptor ShortAcceptor(Io, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto BulkEndpoint = BulkAcceptor.local_endpoint();
        const auto ShortEndpoint = ShortAcceptor.local_endpoint();

        std::atomic<std::size_t> BulkVerified{0U};
        std::atomic<std::size_t> BulkCompleted{0U};
        std::mutex UnusedMutex;
        std::vector<double> UnusedDurations;
        const std::vector<std::byte> BulkChunk(32U * 1024U, std::byte{0x5A});

        Net::co_spawn(Io, AcceptLongLoop(BulkAcceptor, Pool, BulkVerified, BulkStreams, BulkBytesPerStream, 0U),
            Net::detached);
        Net::co_spawn(Io, AcceptEchoLoop(ShortAcceptor, ShortRequests), Net::detached);

        for (std::size_t Index = 0U; Index < BulkStreams; ++Index)
        {
            Net::co_spawn(Io,
                RunLongClientStream(BulkEndpoint, BulkChunk, BulkBytesPerStream, false, UnusedMutex,
                    UnusedDurations, BulkCompleted),
                Net::detached);
        }

        ShortClientMetrics ShortMetrics;
        ShortMetrics.Latencies.reserve(ShortRequests);
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Worker = 0U; Worker < ShortConcurrency; ++Worker)
        {
            Net::co_spawn(Io, RunShortClientWorker(ShortEndpoint, ShortMetrics, ShortRequests), Net::detached);
        }

        std::vector<std::thread> Threads;
        for (std::size_t ThreadIndex = 0U; ThreadIndex < 4U; ++ThreadIndex)
        {
            Threads.emplace_back([&Io]() { Io.run(); });
        }
        for (auto& Thread : Threads)
        {
            Thread.join();
        }
        const auto WallSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        std::printf("[PublicNet MixedHighLoad] bulk=%zu short=%zu wall=%.3fs short_p50=%.3fms "
                    "short_p95=%.3fms short_p99=%.3fms\n",
            BulkStreams, ShortRequests, WallSeconds, PercentileMs(ShortMetrics.Latencies, 0.50),
            PercentileMs(ShortMetrics.Latencies, 0.95), PercentileMs(ShortMetrics.Latencies, 0.99));

        EXPECT_EQ(BulkVerified.load(), BulkStreams);
        EXPECT_EQ(BulkCompleted.load(), BulkStreams);
        EXPECT_EQ(ShortMetrics.Succeeded.load(), ShortRequests);
        EXPECT_EQ(Pool.UsedBytes(), 0U);
    }
} // namespace
