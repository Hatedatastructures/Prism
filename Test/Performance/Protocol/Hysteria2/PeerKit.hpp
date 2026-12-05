/**
 * @file PeerKit.hpp
 * @brief Hysteria2 性能测试辅助。
 * @details 服务端协程通过完成通道与测试同步。
 * @note 性能测试使用简化流工厂，不代表生产端到端性能。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/Bench.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

/** @brief Boost.Asio 命名空间别名。 */
namespace Net = boost::asio;

namespace
{
    /** @brief Hysteria2 协议命名空间别名。 */
    namespace Hysteria2 = Prism::Hysteria2;

    /** @brief Hysteria2 测试目标地址类型。 */
    using Address = Hysteria2::Address;
    /** @brief 通用基准选项类型。 */
    using BenchOptions = Prism::BenchOptions;
    /** @brief 通用基准报告类型。 */
    using BenchReport = Prism::BenchReport;
    /** @brief Hysteria2 客户端配置类型。 */
    using ClientConfig = Hysteria2::ClientConfig;
    /** @brief 通知任务完成或异常的布尔通道类型。 */
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;
    /** @brief Prism 协议错误码类型。 */
    using Error = Prism::Error;
    /** @brief 测试使用的多态执行器类型。 */
    using ExecutorType = Net::any_io_executor;
    /** @brief 测试内存流类型。 */
    using MemStream = Prism::MemStream;
    /** @brief Hysteria2 服务端配置类型。 */
    using ServerConfig = Hysteria2::ServerConfig;
    /** @brief 共享持有的测试内存流。 */
    using SharedMemoryStream = std::shared_ptr<MemStream>;
    /** @brief 共享持有的测试任务完成状态。 */
    using SharedTask = std::shared_ptr<struct TaskResult>;

    using Prism::BenchPrismThroughput;
    using Prism::MakeMemoryPair;

    /** @brief 客户端和服务端共用的测试认证密码。 */
    constexpr std::string_view Password = "pw123456";

    /** @brief 配置测试服务端的流、预期字节和回声行为。 */
    struct ServerOptions
    {
        /** @brief 服务端接管的共享内存流。 */
        SharedMemoryStream Stream;
        /** @brief 服务端必须读取的 payload 字节数。 */
        std::size_t ExpectedBytes{0};
        /** @brief 单次读取和回显使用的块大小。 */
        std::size_t BlockSize{64 * 1024};
        /** @brief 是否把读取内容写回客户端。 */
        bool Echo{false};
    };

    /** @brief 提供测试任务完成通知通道。 */
    struct TaskResult
    {
        /**
         * @brief 创建使用指定执行器的完成通知状态。
         * @param Executor 按值接收的完成通道执行器。
         */
        explicit TaskResult(ExecutorType Executor)
            : Done(std::move(Executor), 1)
        {
        }

        /** @brief 容量为一项的任务完成或异常通知通道。 */
        CompletionChannel Done;
    };

    /**
     * @brief 运行测试协程并传播其异常。
     * @tparam Awaitable 测试协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的测试协程。
     * @note 主协程完成即停止本次事件循环，可能留下尚未执行的回调。
     */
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
            Exception = std::move(ErrorValue);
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

    /**
     * @brief 创建使用测试密码的客户端配置。
     * @return 保存 Password 副本的客户端配置。
     */
    [[nodiscard]] auto MakeClientConfig()
        -> ClientConfig
    {
        return ClientConfig{std::string(Password)};
    }

    /**
     * @brief 创建使用测试密码的服务端配置。
     * @return 保存 Password 副本的服务端配置。
     */
    [[nodiscard]] auto MakeServerConfig()
        -> ServerConfig
    {
        return ServerConfig{std::string(Password)};
    }

    /**
     * @brief 创建性能测试使用的固定目标地址。
     * @return IPv4 93.184.216.34 端口 443 的地址值。
     */
    [[nodiscard]] auto MakeDestination()
        -> Address
    {
        Address Destination{};
        Destination.Type = Hysteria2::AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443;
        return Destination;
    }

    /**
     * @brief 按总量和块大小计算基准样本数。
     * @param Options 借用的总字节数与块大小。
     * @return 向上取整的块数；块大小为零时返回零。
     */
    [[nodiscard]] auto ExpectedSamples(const BenchOptions &Options)
        -> std::size_t
    {
        if (Options.Block == 0)
        {
            return 0;
        }
        auto Samples = Options.Total / Options.Block;
        if (Options.Total % Options.Block != 0)
        {
            ++Samples;
        }
        return Samples;
    }

    /**
     * @brief 启动测试子任务并返回完成通知 owner。
     * @param Executor 按值接收的完成通道执行器。
     * @param Coroutine 按值移交的子任务协程。
     * @return 共享持有的任务完成状态。
     */
    [[nodiscard]] auto SpawnTask(
        ExecutorType Executor,
        Net::awaitable<void> Coroutine)
        -> SharedTask
    {
        const auto Task = std::make_shared<TaskResult>(std::move(Executor));
        auto Completion = [Task](std::exception_ptr Exception) -> void
        {
            const bool Completed = Exception == nullptr;
            (void)Task->Done.try_send(
                boost::system::error_code{},
                Completed);
        };
        Net::co_spawn(
            Task->Done.get_executor(),
            std::move(Coroutine),
            std::move(Completion));
        return Task;
    }

    /**
     * @brief 等待测试子任务的完成通知。
     * @param Task 借用的任务 owner，须保持有效至协程结束。
     * @return 协程正常完成时返回 true；任务为空、通道错误或协程抛异常时返回 false。
     */
    [[nodiscard]] auto WaitTask(const SharedTask &Task)
        -> Net::awaitable<bool>
    {
        if (!Task)
        {
            co_return false;
        }
        boost::system::error_code ErrorCode;
        const auto Completed = co_await Task->Done.async_receive(
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            co_return false;
        }
        co_return Completed;
    }

    /**
     * @brief 运行读取指定字节并可回显的测试服务端。
     * @param Options 按值接收的流、读取总量、块大小和回显选项。
     * @return 等待读取和可选回显完成；参数、认证或 I/O 失败时抛出异常。
     */
    auto RunServer(ServerOptions Options)
        -> Net::awaitable<void>
    {
        if (!Options.Stream)
        {
            throw std::runtime_error("Hysteria2 server stream is empty");
        }
        if (Options.ExpectedBytes == 0)
        {
            throw std::runtime_error("Hysteria2 server byte count is zero");
        }
        if (Options.BlockSize == 0)
        {
            throw std::runtime_error("Hysteria2 server block size is zero");
        }

        auto [HandshakeError, Request, Connection] = co_await Hysteria2::Accept(
            std::move(Options.Stream),
            MakeServerConfig());
        if (HandshakeError != Error::None || !Connection)
        {
            throw std::runtime_error("Hysteria2 server authentication failed");
        }
        EXPECT_EQ(Request.dst.Port, 443u);
        if (Request.dst.Port != 443u)
        {
            throw std::runtime_error("Hysteria2 server target mismatch");
        }

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        while (Received < Options.ExpectedBytes)
        {
            const auto ReadSize = std::min(
                Options.BlockSize,
                Options.ExpectedBytes - Received);
            const auto ReadWindow = std::span<std::byte>(
                Buffer.data(),
                ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            if (Read.Failure.Failed())
            {
                throw std::runtime_error("Hysteria2 server read failed");
            }
            const auto Count = Read.Bytes;
            if (Count == 0)
            {
                throw std::runtime_error(
                    "Hysteria2 server received incomplete data");
            }
            if (Count > ReadSize)
            {
                throw std::runtime_error(
                    "Hysteria2 server read exceeded buffer");
            }

            if (Options.Echo)
            {
                std::size_t Written = 0;
                while (Written < Count)
                {
                    const auto WriteWindow = std::span<const std::byte>(
                        Buffer.data() + Written,
                        Count - Written);
                    const auto Write = co_await Connection->WriteSome(WriteWindow);
                    if (Write.Failure.Failed())
                    {
                        throw std::runtime_error(
                            "Hysteria2 server echo failed");
                    }
                    const auto WriteCount = Write.Bytes;
                    if (WriteCount == 0)
                    {
                        throw std::runtime_error(
                            "Hysteria2 server echo made no progress");
                    }
                    if (WriteCount > WriteWindow.size())
                    {
                        throw std::runtime_error(
                            "Hysteria2 server echo exceeded buffer");
                    }
                    Written += WriteCount;
                }
            }
            Received += Count;
        }
        (void)Connection->Close();
    }

    /**
     * @brief 在单条内存 Hysteria2 连接上运行基准。
     * @param IoContext 驱动服务端和客户端任务的事件循环。
     * @param Options 借用的总字节数和块大小。
     * @return 等待连接、测量、关闭和等待服务端任务后的基准报告。
     */
    [[nodiscard]] auto RunBenchConnection(
        Net::io_context &IoContext,
        const BenchOptions &Options)
        -> Net::awaitable<BenchReport>
    {
        auto [ClientMemory, ServerMemory] =
            MakeMemoryPair(IoContext.get_executor());
        const auto ServerStream = std::make_shared<MemStream>(
            std::move(ServerMemory));
        const auto ServerTask = SpawnTask(
            IoContext.get_executor(),
            RunServer(ServerOptions{
                ServerStream,
                Options.Total,
                Options.Block,
                true}));

        auto [HandshakeError, Client] = co_await Hysteria2::Connect(
            std::make_shared<MemStream>(std::move(ClientMemory)),
            MakeClientConfig(),
            MakeDestination());
        EXPECT_EQ(HandshakeError, Error::None);
        EXPECT_NE(Client, nullptr);
        if (HandshakeError != Error::None || !Client)
        {
            (void)ServerStream->Close();
            (void)co_await WaitTask(ServerTask);
            co_return BenchReport{};
        }

        const auto BenchResult = co_await BenchPrismThroughput(
            *Client,
            *Client,
            Options);
        EXPECT_TRUE(BenchResult.Failure.Succeeded());
        EXPECT_EQ(BenchResult.BytesWritten, Options.Total);
        EXPECT_EQ(BenchResult.BytesRead, Options.Total);
        (void)Client->Close();
        const auto ServerCompleted = co_await WaitTask(ServerTask);
        EXPECT_TRUE(ServerCompleted);
        co_return BenchResult.Report;
    }

    /**
     * @brief 依次运行吞吐与延迟基准并写出报告。
     * @param IoContext 驱动两条测量连接的事件循环。
     * @param ThroughputReport 接收 64 MiB、64 KiB 块大小报告的输出。
     * @param LatencyReport 接收 4000 KiB、4 KiB 块大小报告的输出。
     * @return 等待两项基准全部结束。
     */
    auto RunBenchmarks(
        Net::io_context &IoContext,
        BenchReport &ThroughputReport,
        BenchReport &LatencyReport)
        -> Net::awaitable<void>
    {
        BenchOptions ThroughputOptions;
        ThroughputOptions.Total = 64 * 1024 * 1024;
        ThroughputOptions.Block = 64 * 1024;
        ThroughputReport = co_await RunBenchConnection(
            IoContext,
            ThroughputOptions);

        BenchOptions LatencyOptions;
        LatencyOptions.Total = 1000 * 4 * 1024;
        LatencyOptions.Block = 4 * 1024;
        LatencyReport = co_await RunBenchConnection(
            IoContext,
            LatencyOptions);
    }

} // namespace
