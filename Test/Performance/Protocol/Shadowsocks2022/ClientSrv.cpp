/**
 * @file ClientSrv.cpp
 * @brief 使用内存流检查 SS2022 握手和传输字节数，并测量吞吐和延迟。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/Bench.hpp>
#include <gtest/gtest.h>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Shadowsocks = Prism::Shadowsocks2022;

    using Address = Shadowsocks::Address;
    using AddressType = Shadowsocks::AddressType;
    using BenchOptions = Prism::BenchOptions;
    using BenchReport = Prism::BenchReport;
    using ClientConfig = Shadowsocks::ClientConfig;
    using Error = Prism::Error;
    using MemStream = Prism::MemStream;
    using ServerConfig = Shadowsocks::ServerConfig;
    using SharedIoCarrier = Prism::SharedIoCarrier;
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;
    inline constexpr std::array<std::uint8_t, 16> PerfPsk{
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30};

    /** @brief 持有服务端完成信号、异常和防重复通知状态。 */
    struct ServerCompletion final
    {
        explicit ServerCompletion(Net::any_io_executor Executor)
            : Done(std::make_shared<CompletionChannel>(Executor, 1)),
              Failure(std::make_shared<std::exception_ptr>()),
              Signaled(std::make_shared<std::atomic_bool>(false))
        {
        }

        std::shared_ptr<CompletionChannel> Done;
        std::shared_ptr<std::exception_ptr> Failure;
        std::shared_ptr<std::atomic_bool> Signaled;
    };

    auto CompleteServer(
        const std::shared_ptr<ServerCompletion> &Completion,
        const bool Completed,
        std::exception_ptr Failure)
        -> void
    {
        if (Completion->Signaled->exchange(true))
        {
            return;
        }
        *Completion->Failure = std::move(Failure);
        (void)Completion->Done->try_send(boost::system::error_code{}, Completed);
    }

    /** @brief 持有 Shadowsocks 2022 服务端载体、配置和完成状态。 */
    struct ServerSession final
    {
        SharedIoCarrier Transport;
        ServerConfig Config;
        std::shared_ptr<ServerCompletion> Completion;
    };

    /** @brief 指定服务端预期接收字节数和回显模式。 */
    struct TransferSpec final
    {
        std::size_t ExpectedBytes;
        bool Echo;
    };

    /** @brief 保存服务端完成状态及异常。 */
    struct ServerResult final
    {
        bool Completed{false};
        std::exception_ptr Failure;
    };

    auto AwaitServer(
        const std::shared_ptr<ServerCompletion> &Completion)
        -> Net::awaitable<ServerResult>
    {
        const auto Completed =
            co_await Completion->Done->async_receive(Net::use_awaitable);
        co_return ServerResult{Completed, *Completion->Failure};
    }

    /** @brief 保存客户端连接、失败结果及异常。 */
    struct ClientResult final
    {
        SharedIoCarrier Connection;
        Prism::Fault::Failure Failure{};
        std::exception_ptr Exception;
    };

    auto ConnectClient(
        SharedIoCarrier Transport,
        ClientConfig Config,
        Address Target)
        -> Net::awaitable<ClientResult>
    {
        const auto KeepAlive = Transport;
        try
        {
            auto Result = co_await Shadowsocks::Connect(
                std::move(Transport), std::move(Config), std::move(Target));
            if (!Result)
            {
                co_return ClientResult{nullptr, Result.error(), nullptr};
            }
            co_return ClientResult{*std::move(Result), {}, nullptr};
        }
        catch (...)
        {
            if (KeepAlive)
            {
                (void)KeepAlive->Close();
            }
            co_return ClientResult{
                nullptr, {}, std::current_exception()};
        }
    }

    /** @brief 保存已发送字节数和传输异常。 */
    struct TransferResult final
    {
        std::size_t Sent{0};
        std::exception_ptr Failure;
    };

    auto WriteTransfer(
        const SharedIoCarrier &Client,
        const std::size_t Total)
        -> Net::awaitable<TransferResult>
    {
        constexpr std::size_t Block = 64 * 1024;
        std::vector<std::uint8_t> Payload(Block, 0x6E);
        std::size_t Sent = 0;
        try
        {
            while (Sent < Total)
            {
                const auto WriteSize = std::min(Block, Total - Sent);
                std::error_code WriteError;
                const auto Write = co_await Client->WriteSome(
                    std::span<const std::byte>(
                        reinterpret_cast<const std::byte *>(Payload.data()),
                        WriteSize));
                WriteError = Prism::Fault::ToNative(Write.Failure);
                const auto Written = Write.Bytes;
                if (WriteError || Written == 0 || Written > WriteSize)
                {
                    break;
                }
                Sent += Written;
            }
        }
        catch (...)
        {
            (void)Client->Close();
            co_return TransferResult{Sent, std::current_exception()};
        }
        co_return TransferResult{Sent, nullptr};
    }

    template <typename Awaitable>
    auto RunCoroutine(
        Net::io_context &IoContext,
        Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto Completion =
            [&Exception](std::exception_ptr ErrorValue) -> void
        {
            if (!Exception)
            {
                Exception = std::move(ErrorValue);
            }
        };
        IoContext.restart();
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

    auto RunServer(
        ServerSession Session,
        TransferSpec Spec)
        -> Net::awaitable<void>
    {
        try
        {
            auto AcceptResult = co_await Shadowsocks::Accept(
                Session.Transport, Session.Config);
            if (!AcceptResult)
            {
                CompleteServer(Session.Completion, false, nullptr);
                co_return;
            }
            const auto &Request = AcceptResult->Request;
            auto Connection = std::move(AcceptResult->Connection);
            (void)Request;
            if (!Connection)
            {
                CompleteServer(Session.Completion, false, nullptr);
                co_return;
            }

            std::array<std::byte, 128 * 1024> Buffer{};
            std::size_t Done = 0;
            std::error_code ReadError;
            while (Done < Spec.ExpectedBytes)
            {
                const auto ReadSize =
                    std::min(Buffer.size(), Spec.ExpectedBytes - Done);
                auto ReadWindow = std::span<std::byte>(
                    Buffer.data(),
                    ReadSize);
                const auto Read = co_await Connection->ReadSome(ReadWindow);
                ReadError = Prism::Fault::ToNative(Read.Failure);
                const auto Count = Read.Bytes;
                if (ReadError || Count == 0 || Count > ReadSize)
                {
                    break;
                }
                Done += Count;
                if (Spec.Echo)
                {
                    std::error_code WriteError;
                    auto WriteWindow = std::span<const std::byte>(
                        Buffer.data(),
                        Count);
                    const auto Write = co_await Connection->WriteSome(WriteWindow);
                    WriteError = Prism::Fault::ToNative(Write.Failure);
                    const auto Written = Write.Bytes;
                    if (WriteError || Written != Count)
                    {
                        break;
                    }
                }
            }

            (void)Connection->Close();
            // 完成标志只比较读取字节数，不代表最后一次回显成功。
            CompleteServer(Session.Completion, Done == Spec.ExpectedBytes, nullptr);
        }
        catch (...)
        {
            if (Session.Transport)
            {
                (void)Session.Transport->Close();
            }
            throw;
        }
    }

    auto SpawnServer(
        Net::io_context &IoContext,
        ServerSession Session,
        TransferSpec Spec)
        -> void
    {
        const auto Completion = Session.Completion;
        auto ServerCompletion =
            [Completion](std::exception_ptr Exception) -> void
        {
            CompleteServer(Completion, false, std::move(Exception));
        };
        Net::co_spawn(
            IoContext.get_executor(),
            RunServer(std::move(Session), Spec),
            std::move(ServerCompletion));
    }

    [[nodiscard]] auto MakeServerConfig()
        -> ServerConfig
    {
        ServerConfig Config;
        Config.Psk = PerfPsk;
        return Config;
    }

    [[nodiscard]] auto MakeClientConfig()
        -> ClientConfig
    {
        ClientConfig Config;
        Config.Psk = PerfPsk;
        return Config;
    }

    /** @brief 持有内存载体的客户端与服务端。 */
    struct MemoryPair final
    {
        MemStream Client;
        MemStream Server;
    };

    /** @brief 指定内存载体传输；借用的事件循环须覆盖传输协程。 */
    struct TransferRequest final
    {
        Net::io_context &IoContext;
        MemoryPair Streams;
        std::size_t Total;
    };

    /**
     * @brief 驱动 SS2022 单向传输并等待服务端完成通知。
     * @param Request 包含传输设置及借用的事件循环，须保持有效至协程结束。
     * @return 等待客户端写入及服务端完成；捕获到的异常在等待后重新抛出。
     */
    auto RunTransfer(TransferRequest Request)
        -> Net::awaitable<void>
    {
        auto ClientTransport = std::make_shared<MemStream>(
            std::move(Request.Streams.Client));
        auto ServerTransport = std::make_shared<MemStream>(
            std::move(Request.Streams.Server));
        auto Completion = std::make_shared<ServerCompletion>(
            Request.IoContext.get_executor());
        SpawnServer(
            Request.IoContext,
            ServerSession{ServerTransport, MakeServerConfig(), Completion},
            TransferSpec{Request.Total, false});
        auto ClientResult = co_await ConnectClient(
            ClientTransport, MakeClientConfig(), MakeDestination());
        const auto HandshakeFailure = ClientResult.Failure;
        auto Client = std::move(ClientResult.Connection);
        EXPECT_TRUE(HandshakeFailure.Succeeded());
        EXPECT_NE(Client, nullptr);
        std::exception_ptr Exception = std::move(ClientResult.Exception);
        TransferResult Written;
        if (!Exception && HandshakeFailure.Succeeded() && Client)
        {
            Written = co_await WriteTransfer(Client, Request.Total);
            if (Written.Failure)
            {
                Exception = std::move(Written.Failure);
            }
        }
        EXPECT_EQ(Written.Sent, Request.Total);
        if (Client)
        {
            (void)Client->Close();
        }
        if (Exception || HandshakeFailure.Failed() || !Client)
        {
            (void)ClientTransport->Close();
            (void)ServerTransport->Close();
        }
        const auto ServerResult = co_await AwaitServer(Completion);
        if (!Exception && ServerResult.Failure)
        {
            Exception = std::move(ServerResult.Failure);
        }
        EXPECT_TRUE(ServerResult.Completed);
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /** @brief 提供基准事件循环和报告；借用对象须保持至基准协程退出。 */
    struct BenchRequest final
    {
        Net::io_context &IoContext;
        BenchReport &Throughput;
        BenchReport &Latency;
    };

    /** @brief 指定基准传输总字节数和分块大小。 */
    struct BenchSpec final
    {
        std::size_t Total;
        std::size_t Block;
    };

    auto RunBenchMeasurement(
        const SharedIoCarrier &Client,
        BenchSpec Spec,
        BenchReport &Report)
        -> Net::awaitable<std::exception_ptr>
    {
        try
        {
            BenchOptions Options;
            Options.Total = Spec.Total;
            Options.Block = Spec.Block;
            const auto Result = co_await Prism::BenchPrismThroughput(
                *Client, *Client, Options);
            Report = Result.Report;
            if (Result.Failure.Failed())
            {
                throw std::system_error(
                    Prism::Fault::ToNative(Result.Failure));
            }
        }
        catch (...)
        {
            (void)Client->Close();
            co_return std::current_exception();
        }
        co_return nullptr;
    }

    /**
     * @brief 执行一轮回显基准并等待服务端完成通知。
     * @param IoContext 驱动传输的事件循环，须保持有效至协程结束。
     * @param Spec 本轮的总字节数和块大小。
     * @param[out] Report 接收基准报告，须保持有效至协程结束。
     * @return 等待基准及服务端完成；捕获到的异常在等待后重新抛出。
     */
    auto RunBenchOne(
        Net::io_context &IoContext,
        BenchSpec Spec,
        BenchReport &Report)
        -> Net::awaitable<void>
    {
        auto [ClientMemory, ServerMemory] = Prism::MakeMemoryPair(
            IoContext.get_executor());
        auto ClientTransport = std::make_shared<MemStream>(
            std::move(ClientMemory));
        auto ServerTransport = std::make_shared<MemStream>(
            std::move(ServerMemory));
        auto Completion = std::make_shared<ServerCompletion>(
            IoContext.get_executor());
        SpawnServer(
            IoContext,
            ServerSession{ServerTransport, MakeServerConfig(), Completion},
            TransferSpec{Spec.Total, true});
        auto Result = co_await ConnectClient(
            ClientTransport, MakeClientConfig(), MakeDestination());
        auto Client = std::move(Result.Connection);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_NE(Client, nullptr);
        std::exception_ptr Exception = std::move(Result.Exception);
        if (!Exception && Result.Failure.Succeeded() && Client)
        {
            Exception = co_await RunBenchMeasurement(Client, Spec, Report);
        }
        if (Client)
        {
            (void)Client->Close();
        }
        if (Exception || Result.Failure.Failed() || !Client)
        {
            (void)ClientTransport->Close();
            (void)ServerTransport->Close();
        }
        const auto ServerResult = co_await AwaitServer(Completion);
        if (!Exception && ServerResult.Failure)
        {
            Exception = std::move(ServerResult.Failure);
        }
        EXPECT_TRUE(ServerResult.Completed);
        EXPECT_EQ(Report.Bytes, Spec.Total);
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 依次运行 SS2022 吞吐和延迟基准。
     * @param Request 两轮报告和事件循环的借用，须保持有效至协程结束。
     * @return 等待两轮基准及其服务端完成。
     */
    auto RunBenchmarks(BenchRequest Request)
        -> Net::awaitable<void>
    {
        co_await RunBenchOne(
            Request.IoContext,
            BenchSpec{64 * 1024 * 1024, 64 * 1024},
            Request.Throughput);
        co_await RunBenchOne(
            Request.IoContext,
            BenchSpec{1000 * 4 * 1024, 4 * 1024},
            Request.Latency);
    }

    TEST(Ss2022ClientServer, HandshakeAndTransfer100MB)
    {
        Net::io_context IoContext;
        auto [ClientInput, ServerInput] = Prism::MakeMemoryPair(IoContext.get_executor());
        RunCoroutine(IoContext, RunTransfer(TransferRequest{
            IoContext, MemoryPair{std::move(ClientInput), std::move(ServerInput)},
            100 * 1024 * 1024}));
    }

    TEST(Ss2022ClientServer, ThroughputLatency)
    {
        Net::io_context IoContext;
        BenchReport ThroughputReport{};
        BenchReport LatencyReport{};
        RunCoroutine(IoContext, RunBenchmarks(BenchRequest{
            IoContext, ThroughputReport, LatencyReport}));
        EXPECT_GT(ThroughputReport.MiBPerSecond, 0.0);
        EXPECT_GT(LatencyReport.Samples, 0u);
        std::printf(
            "ss2022 throughput: %.1f Mbps (%.1f MiB/s) | latency(ms): avg %.3f p50 %.3f "
            "p95 %.3f p99 %.3f (min %.3f max %.3f) samples=%zu\n",
            ThroughputReport.MegabitsPerSecond(), ThroughputReport.MiBPerSecond, LatencyReport.LatencyAvg,
            LatencyReport.LatencyP50, LatencyReport.LatencyP95,
            LatencyReport.LatencyP99, LatencyReport.LatencyMin,
            LatencyReport.LatencyMax, LatencyReport.Samples);
    }

} // namespace
