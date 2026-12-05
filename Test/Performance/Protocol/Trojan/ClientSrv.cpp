/**
 * @file ClientSrv.cpp
 * @brief 使用内存流检查 Trojan 传输字节数并测量吞吐和延迟。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/Bench.hpp>
#include <gtest/gtest.h>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Trojan = Prism::Trojan;

    using Address = Trojan::Address;
    using AddressType = Trojan::AddressType;
    using BenchOptions = Prism::BenchOptions;
    using BenchReport = Prism::BenchReport;
    using ClientConfig = Trojan::ClientConfig;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using ServerConfig = Trojan::ServerConfig;
    /** @brief 指定 Trojan 服务端接收量、分块大小和回显模式。 */
    struct ServerOptions
    {
        std::size_t ExpectedBytes;
        std::size_t BlockSize;
        bool Echo;
    };

    template <typename Awaitable>
    auto RunCoroutine(
        Net::io_context &IoContext,
        Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto Completion =
            [&Exception, &IoContext](std::exception_ptr ErrorValue) -> void
        {
            Exception = ErrorValue;
            IoContext.stop();
        };
        Net::co_spawn(
            IoContext,
            std::move(Coroutine),
            std::move(Completion));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    [[nodiscard]] auto MakeDestination()
        -> Address
    {
        Address Destination;
        Destination.Type = AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443;
        return Destination;
    }

    [[nodiscard]] auto MakeServerConfig()
        -> ServerConfig
    {
        return ServerConfig{"pw123456"};
    }

    [[nodiscard]] auto MakeClientConfig()
        -> ClientConfig
    {
        return ClientConfig{"pw123456"};
    }

    auto RunServer(
        std::shared_ptr<MemStream> Stream,
        ServerOptions Options)
        -> Net::awaitable<void>
    {
        const auto ServerConfigValue = MakeServerConfig();
        auto AcceptResult = co_await Trojan::Accept(
            std::move(Stream),
            ServerConfigValue);
        EXPECT_TRUE(AcceptResult);
        if (AcceptResult) EXPECT_TRUE(AcceptResult->Connection);
        if (!AcceptResult || !AcceptResult->Connection)
        {
            throw std::runtime_error("Trojan server handshake failed");
        }
        auto Connection = std::move(AcceptResult->Connection);
        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        while (Received < Options.ExpectedBytes)
        {
            const auto ReadSize = std::min(
                Options.BlockSize,
                Options.ExpectedBytes - Received);
            auto ReadWindow = std::span<std::byte>(
                Buffer.data(),
                ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > ReadSize)
            {
                throw std::runtime_error("Trojan server read failed");
            }
            if (Options.Echo)
            {
                const auto WriteWindow = std::span<const std::byte>(
                    Buffer.data(),
                    Read.Bytes);
                const auto Written = co_await Connection->WriteExact(WriteWindow);
                if (Written.Failure.Failed() || Written.Bytes != Read.Bytes)
                {
                    throw std::runtime_error("Trojan server echo failed");
                }
            }
            Received += Read.Bytes;
        }
        const auto Close = Connection->Close();
        if (!Close)
        {
            throw std::runtime_error("Trojan server close failed");
        }
        const auto Drain = co_await Connection->Activity()->Drain();
        if (!Drain)
        {
            throw std::runtime_error("Trojan server drain failed");
        }
        if (Received != Options.ExpectedBytes)
        {
            throw std::runtime_error("Trojan server received incomplete data");
        }
    }

    auto SpawnServer(
        ExecutorType Executor,
        Net::awaitable<void> Operation,
        const std::shared_ptr<std::atomic_bool> &Completed)
        -> void
    {
        auto Completion =
            [Completed](std::exception_ptr Exception) -> void
        {
            Completed->store(
                Exception == nullptr,
                std::memory_order_release);
        };
        Net::co_spawn(
            Executor,
            std::move(Operation),
            std::move(Completion));
    }

    [[nodiscard]] auto WaitForFlag(
        ExecutorType Executor,
        const std::shared_ptr<std::atomic_bool> &Flag)
        -> Net::awaitable<bool>
    {
        Net::steady_timer Timer(Executor);
        const auto Deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!Flag->load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < Deadline)
        {
            Timer.expires_after(std::chrono::milliseconds(1));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        co_return Flag->load(std::memory_order_acquire);
    }

    /** @brief 指定 Trojan 传输场景；借用的事件循环须覆盖传输协程。 */
    struct TransferScenarioRequest final
    {
        Net::io_context &IoContext;
        MemStream ClientStream;
        MemStream ServerStream;
        std::size_t TotalBytes;
        std::size_t BlockSize;
        bool Echo;
    };

    /**
     * @brief 运行 Trojan 客户端传输并等待服务端成功标志或超时。
     * @param Request 传输配置；其中的事件循环须保持有效至协程结束。
     * @return 等待传输和客户端排空，连接失败时提前结束。
     */
    auto RunTransferScenario(TransferScenarioRequest Request)
        -> Net::awaitable<void>
    {
        const auto ServerCompleted =
            std::make_shared<std::atomic_bool>(false);
        SpawnServer(
            Request.IoContext.get_executor(),
            RunServer(
                std::make_shared<MemStream>(std::move(Request.ServerStream)),
                ServerOptions{
                    Request.TotalBytes,
                    Request.BlockSize,
                    Request.Echo}),
            ServerCompleted);
        const auto ClientConfigValue = MakeClientConfig();
        const auto Destination = MakeDestination();
        auto ClientResult = co_await Trojan::Connect(Trojan::ConnectParameters{
            std::make_shared<MemStream>(std::move(Request.ClientStream)),
            ClientConfigValue,
            Destination});
        EXPECT_TRUE(ClientResult);
        if (ClientResult) EXPECT_TRUE(*ClientResult);
        if (!ClientResult || !*ClientResult)
        {
            co_return;
        }
        auto Client = std::move(*ClientResult);
        std::vector<std::uint8_t> Payload(Request.BlockSize, 0x4D);
        std::size_t Sent = 0;
        while (Sent < Request.TotalBytes)
        {
            const auto WriteSize = std::min(Request.BlockSize, Request.TotalBytes - Sent);
            const auto WriteWindow = std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), WriteSize);
            const auto Written = co_await Client->WriteSome(WriteWindow);
            if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > WriteSize)
            {
                break;
            }
            Sent += Written.Bytes;
            co_await Net::post(Request.IoContext.get_executor(), Net::use_awaitable);
        }
        EXPECT_EQ(Sent, Request.TotalBytes);
        const auto Done = co_await WaitForFlag(
            Request.IoContext.get_executor(), ServerCompleted);
        EXPECT_TRUE(Done);
        EXPECT_TRUE(ServerCompleted->load(std::memory_order_acquire));
        const auto Close = Client->Close();
        EXPECT_TRUE(Close);
        const auto Drain = co_await Client->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /** @brief 提供 Trojan 基准资源；借用的事件循环和报告须保持至协程退出。 */
    struct ThroughputLatencyRequest final
    {
        Net::io_context &IoContext;
        BenchReport *ThroughputReport;
        BenchReport *LatencyReport;
    };

    /**
     * @brief 依次运行吞吐和延迟基准，并等待服务端成功标志或超时。
     * @param Request 基准输出及事件循环的借用，须保持有效至协程结束。
     * @return 等待已启动的基准流程；客户端连接失败时提前结束。
     */
    auto RunThroughputLatency(ThroughputLatencyRequest Request)
        -> Net::awaitable<void>
    {
        auto [ClientStream, ServerStream] =
            Prism::MakeMemoryPair(Request.IoContext.get_executor());
        constexpr std::size_t ThroughputTotal = 64 * 1024 * 1024;
        const auto ThroughputServerCompleted =
            std::make_shared<std::atomic_bool>(false);
        SpawnServer(
            Request.IoContext.get_executor(),
            RunServer(
                std::make_shared<MemStream>(std::move(ServerStream)),
                ServerOptions{ThroughputTotal, 64 * 1024, true}),
            ThroughputServerCompleted);
        auto ThroughputResult = co_await Trojan::Connect(Trojan::ConnectParameters{
            std::make_shared<MemStream>(std::move(ClientStream)),
            MakeClientConfig(), MakeDestination()});
        EXPECT_TRUE(ThroughputResult);
        if (ThroughputResult) EXPECT_TRUE(*ThroughputResult);
        if (!ThroughputResult || !*ThroughputResult)
        {
            co_return;
        }
        auto ThroughputClient = std::move(*ThroughputResult);
        BenchOptions ThroughputOptions;
        ThroughputOptions.Total = ThroughputTotal;
        ThroughputOptions.Block = 64 * 1024;
        const auto ThroughputBench = co_await Prism::BenchPrismThroughput(
            *ThroughputClient, *ThroughputClient, ThroughputOptions);
        *Request.ThroughputReport = ThroughputBench.Report;
        EXPECT_TRUE(ThroughputBench.Failure.Succeeded());
        EXPECT_EQ(ThroughputBench.BytesWritten, ThroughputOptions.Total);
        EXPECT_EQ(ThroughputBench.BytesRead, ThroughputOptions.Total);
        EXPECT_EQ(Request.ThroughputReport->Bytes, ThroughputOptions.Total);
        const auto ThroughputClose = ThroughputClient->Close();
        EXPECT_TRUE(ThroughputClose);
        const auto ThroughputDrain = co_await ThroughputClient->Activity()->Drain();
        EXPECT_TRUE(ThroughputDrain);
        const auto ThroughputDone = co_await WaitForFlag(
            Request.IoContext.get_executor(), ThroughputServerCompleted);
        EXPECT_TRUE(ThroughputDone);
        EXPECT_TRUE(ThroughputServerCompleted->load(std::memory_order_acquire));

        auto [LatencyClientStream, LatencyServerStream] =
            Prism::MakeMemoryPair(Request.IoContext.get_executor());
        constexpr std::size_t LatencyTotal = 1000 * 4 * 1024;
        const auto LatencyServerCompleted =
            std::make_shared<std::atomic_bool>(false);
        SpawnServer(
            Request.IoContext.get_executor(),
            RunServer(
                std::make_shared<MemStream>(std::move(LatencyServerStream)),
                ServerOptions{LatencyTotal, 4 * 1024, true}),
            LatencyServerCompleted);
        auto LatencyResult = co_await Trojan::Connect(Trojan::ConnectParameters{
            std::make_shared<MemStream>(std::move(LatencyClientStream)),
            MakeClientConfig(), MakeDestination()});
        EXPECT_TRUE(LatencyResult);
        if (LatencyResult) EXPECT_TRUE(*LatencyResult);
        if (!LatencyResult || !*LatencyResult)
        {
            co_return;
        }
        auto LatencyClient = std::move(*LatencyResult);
        BenchOptions LatencyOptions;
        LatencyOptions.Total = LatencyTotal;
        LatencyOptions.Block = 4 * 1024;
        const auto LatencyBench = co_await Prism::BenchPrismThroughput(
            *LatencyClient, *LatencyClient, LatencyOptions);
        *Request.LatencyReport = LatencyBench.Report;
        EXPECT_TRUE(LatencyBench.Failure.Succeeded());
        EXPECT_EQ(LatencyBench.BytesWritten, LatencyOptions.Total);
        EXPECT_EQ(LatencyBench.BytesRead, LatencyOptions.Total);
        EXPECT_EQ(Request.LatencyReport->Bytes, LatencyOptions.Total);
        const auto LatencyClose = LatencyClient->Close();
        EXPECT_TRUE(LatencyClose);
        const auto LatencyDrain = co_await LatencyClient->Activity()->Drain();
        EXPECT_TRUE(LatencyDrain);
        const auto LatencyDone = co_await WaitForFlag(
            Request.IoContext.get_executor(), LatencyServerCompleted);
        EXPECT_TRUE(LatencyDone);
        EXPECT_TRUE(LatencyServerCompleted->load(std::memory_order_acquire));
    }

    TEST(TrojanClientServer, Transfer100MB)
    {
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        constexpr std::size_t TotalBytes = 100 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        RunCoroutine(IoContext, RunTransferScenario(TransferScenarioRequest{
            IoContext,
            std::move(ClientStream),
            std::move(ServerStream),
            TotalBytes,
            BlockSize,
            false}));
    }

    TEST(TrojanClientServer, ThroughputLatency)
    {
        Net::io_context IoContext;
        BenchReport ThroughputReport;
        BenchReport LatencyReport;
        RunCoroutine(IoContext, RunThroughputLatency(ThroughputLatencyRequest{
            IoContext,
            &ThroughputReport,
            &LatencyReport}));
        EXPECT_GT(ThroughputReport.MiBPerSecond, 0.0);
        EXPECT_GT(LatencyReport.Samples, 0u);
        std::printf(
            "trojan throughput: %.1f Mbps (%.1f MiB/s) | latency(ms): avg %.3f p50 %.3f "
            "p95 %.3f p99 %.3f (min %.3f max %.3f) samples=%zu\n",
            ThroughputReport.MegabitsPerSecond(), ThroughputReport.MiBPerSecond,
            LatencyReport.LatencyAvg,
            LatencyReport.LatencyP50,
            LatencyReport.LatencyP95,
            LatencyReport.LatencyP99,
            LatencyReport.LatencyMin,
            LatencyReport.LatencyMax,
            LatencyReport.Samples);
    }
} // namespace
