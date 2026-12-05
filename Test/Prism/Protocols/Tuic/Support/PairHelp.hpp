/**
 * @file PairHelp.hpp
 * @brief TUIC 客户端、服务端收发与性能测试的共享辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/Bench.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Prism = ::Prism;
    namespace Tuic = Prism::Tuic;

    /** @brief 测试使用的 TUIC 目标地址类型。 */
    using Address = Tuic::Address;
    /** @brief 进程内微基准选项。 */
    using BenchOptions = Prism::BenchOptions;
    /** @brief 进程内微基准结果。 */
    using BenchReport = Prism::BenchReport;
    /** @brief 回环客户端配置。 */
    using ClientConfig = Tuic::ClientConfig;
    /** @brief 携带任务成功标记的完成通道。 */
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;
    /** @brief 测试错误码类型。 */
    using Error = Prism::Error;
    /** @brief 异步操作使用的执行器类型。 */
    using ExecutorType = Net::any_io_executor;
    /** @brief 内存流测试替身。 */
    using MemStream = Prism::MemStream;
    /** @brief 回环服务端配置。 */
    using ServerConfig = Tuic::ServerConfig;
    /** @brief 异步测试任务的共享状态。 */
    using SharedTask = std::shared_ptr<struct TaskResult>;

    /** @brief 引入 TUIC 吞吐基准驱动。 */
    using Prism::BenchPrismThroughput;
    /** @brief 引入内存流成对构造器。 */
    using Prism::MakeMemoryPair;

    /** @brief 配置测试服务端预期读取量、缓冲大小和回显行为。 */
    struct ServerOptions
    {
        /** @brief 预期读取字节数；零表示读取到 EOF。 */
        std::size_t ExpectedBytes{0};
        /** @brief 单次读取和基准分块的大小。 */
        std::size_t BlockSize{64 * 1024};
        /** @brief 服务端是否回显收到的有效字节。 */
        bool Echo{false};
    };

    /** @brief 保存异步测试任务的完成通知与异常。 */
    struct TaskResult
    {
        /**
         * @brief 创建带完成通道的任务状态。
         * @param Executor 完成通道和任务完成回调使用的执行器。
         */
        explicit TaskResult(ExecutorType Executor)
            : Done(std::move(Executor), 1)
        {
        }

        /** @brief 一次完成通知及其成功标记。 */
        CompletionChannel Done;
        /** @brief 协程完成时交付的异常；为空表示正常完成。 */
        std::exception_ptr Exception;
    };

    /** @brief 保存测试客户端和服务端的数据流与认证流。 */
    struct TuicLoopbackStreams final
    {
        /** @brief 客户端业务流端。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 服务端业务流端。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 客户端认证流端。 */
        std::shared_ptr<MemStream> ClientAuth;
        /** @brief 服务端认证流端。 */
        std::shared_ptr<MemStream> ServerAuth;
    };

    /**
     * @brief 创建业务流和认证流的两对回环端点。
     * @param Executor 两对内存流共享的执行器。
     * @return 客户端与服务端业务流、认证流。
     */
    auto MakeTuicLoopbackStreams(ExecutorType Executor)
        -> TuicLoopbackStreams
    {
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(Executor);
        auto [ClientAuthMemory, ServerAuthMemory] = MakeMemoryPair(Executor);
        return TuicLoopbackStreams{
            std::make_shared<MemStream>(std::move(ClientMemory)),
            std::make_shared<MemStream>(std::move(ServerMemory)),
            std::make_shared<MemStream>(std::move(ClientAuthMemory)),
            std::make_shared<MemStream>(std::move(ServerAuthMemory))};
    }

    /** @brief 携带 TUIC 回环传输测试的事件循环、流和数据量。 */
    struct TuicTransferScenarioRequest final
    {
        /** @brief 驱动双端测试的事件循环。 */
        Net::io_context&IoContext;
        /** @brief 按值持有的四条回环流端点。 */
        TuicLoopbackStreams Streams;
        /** @brief 客户端计划发送的业务字节数。 */
        std::size_t TotalBytes{0};
    };

    /** @brief 携带 TUIC 数据报测试的事件循环和回环流。 */
    struct TuicDatagramScenarioRequest final
    {
        /** @brief 驱动双端测试的事件循环。 */
        Net::io_context&IoContext;
        /** @brief 按值持有的四条回环流端点。 */
        TuicLoopbackStreams Streams;
    };

    /**
     * @brief 驱动测试协程并重抛完成时的异常。
     * @tparam Awaitable 测试协程类型。
     * @param IoContext 驱动协程的事件循环；协程完成时停止。
     * @param Coroutine 待运行的测试协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context&IoContext, Awaitable Coroutine)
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
     * @brief 生成固定测试 UUID。
     * @return 全部字节均为 0x55 的 UUID。
     */
    [[nodiscard]] auto MakeUuid()
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        Uuid.fill(0x55);
        return Uuid;
    }

    /**
     * @brief 生成确定性的测试 exporter 输出。
     * @param[out] Output 接收输出字节。
     * @param Label 调用期间借用的派生标签。
     * @param Context 调用期间借用的派生上下文。
     * @return 输出写入后返回 true。
     */
    [[nodiscard]] auto TestExporter(
        std::span<std::uint8_t> Output,
        std::span<const std::uint8_t> Label,
        std::string_view Context)
        -> bool
    {
        std::uint8_t State = 0x5A;
        for (const auto Byte : Label)
        {
            State = static_cast<std::uint8_t>((State * 33U) ^ Byte);
        }
        for (const auto Character : Context)
        {
            State = static_cast<std::uint8_t>(
                (State * 33U) ^ static_cast<std::uint8_t>(Character));
        }
        for (std::size_t Index = 0; Index < Output.size(); ++Index)
        {
            State = static_cast<std::uint8_t>(
                State * 33U + static_cast<std::uint8_t>(Index));
            Output[Index] = State;
        }
        return true;
    }

    /**
     * @brief 构造固定 IPv4 测试目标。
     * @return 端口为 443 的目标地址。
     */
    [[nodiscard]] auto MakeDestination()
        -> Address
    {
        Address Destination{};
        Destination.Type = Tuic::AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443;
        return Destination;
    }

    /**
     * @brief 构造使用固定 UUID、密码和 exporter 的客户端配置。
     * @param AuthStream 按值持有的客户端认证流。
     * @return 可连接回环服务端的客户端配置。
     */
    [[nodiscard]] auto MakeClientConfig(
        std::shared_ptr<MemStream> AuthStream)
        -> ClientConfig
    {
        ClientConfig Config{};
        Config.uuid = MakeUuid();
        Config.password = "pw";
        Config.AuthStream = std::move(AuthStream);
        Config.Exporter = TestExporter;
        return Config;
    }

    /**
     * @brief 构造使用固定 UUID、密码和 exporter 的服务端配置。
     * @param AuthStream 按值持有的服务端认证流。
     * @return 可接受回环客户端的服务端配置。
     */
    [[nodiscard]] auto MakeServerConfig(
        std::shared_ptr<MemStream> AuthStream)
        -> ServerConfig
    {
        ServerConfig Config{};
        Config.uuid = MakeUuid();
        Config.password = "pw";
        Config.AuthStream = std::move(AuthStream);
        Config.Exporter = TestExporter;
        return Config;
    }

    /**
     * @brief 尽力关闭业务流和认证流。
     * @param Stream 可空的业务流端。
     * @param AuthStream 可空的认证流端。
     */
    auto CloseStreams(
        const std::shared_ptr<MemStream>&Stream,
        const std::shared_ptr<MemStream>&AuthStream)
        -> void
    {
        if (Stream)
        {
            (void)Stream->Close();
        }
        if (AuthStream)
        {
            (void)AuthStream->Close();
        }
    }

    /**
     * @brief 在给定执行器上启动一个完成可观察的测试任务。
     * @param Executor 完成通道和任务协程使用的执行器。
     * @param Coroutine 按值移交的测试协程。
     * @return 持有完成通知和异常的任务状态。
     */
    [[nodiscard]] auto SpawnTask(
        ExecutorType Executor,
        Net::awaitable<void> Coroutine)
        -> SharedTask
    {
        const auto Task = std::make_shared<TaskResult>(std::move(Executor));
        auto Completion = [Task](std::exception_ptr Exception) -> void
        {
            Task->Exception = std::move(Exception);
            const bool Completed = Task->Exception == nullptr;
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
     * @brief 等待测试任务的唯一完成通知。
     * @param Task 非空共享任务状态。
     * @return 等待完成；通道失败时返回 false，任务异常时重新抛出。
     */
    [[nodiscard]] auto WaitTask(
        const SharedTask&Task)
        -> Net::awaitable<bool>
    {
        boost::system::error_code ErrorCode;
        const auto Completed = co_await Task->Done.async_receive(
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            co_return false;
        }
        if (Task->Exception)
        {
            std::rethrow_exception(Task->Exception);
        }
        co_return Completed;
    }

    /**
     * @brief 接受服务端连接并按选项读取或回显业务数据。
     * @param Stream 服务端业务流。
     * @param AuthStream 服务端认证流。
     * @param Options 预期字节数、块大小和回显开关。
     * @return 等待认证、读取、可选回显和关闭结束；协议不符时抛出异常。
     */
    auto RunServer(
        std::shared_ptr<MemStream> Stream,
        std::shared_ptr<MemStream> AuthStream,
        ServerOptions Options)
        -> Net::awaitable<void>
    {
        if (Options.BlockSize == 0)
        {
            throw std::runtime_error("TUIC server block size is zero");
        }

        const auto Config = MakeServerConfig(std::move(AuthStream));
        auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
            std::move(Stream),
            Config);
        if (ErrorValue != Error::None || !Connection)
        {
            throw std::runtime_error("TUIC server authentication failed");
        }
        EXPECT_EQ(Request.dst.Port, 443u);
        if (Request.dst.Port != 443u)
        {
            throw std::runtime_error("TUIC server target mismatch");
        }

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        while (Options.ExpectedBytes == 0 || Received < Options.ExpectedBytes)
        {
            std::size_t ReadSize = Buffer.size();
            if (Options.ExpectedBytes > 0)
            {
                const auto Remaining = Options.ExpectedBytes - Received;
                ReadSize = std::min(ReadSize, Remaining);
            }
            const std::span<std::byte> ReadWindow(Buffer.data(), ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            if (Read.Failure.Failed() &&
                Read.Failure.Code != Prism::Fault::Code::Eof)
            {
                throw std::runtime_error("TUIC server read failed");
            }
            const auto Count = Read.Bytes;
            if (Count == 0)
            {
                if (Options.ExpectedBytes > 0 && Received < Options.ExpectedBytes)
                {
                    throw std::runtime_error("TUIC server received incomplete data");
                }
                break;
            }
            if (Count > ReadSize)
            {
                throw std::runtime_error("TUIC server read exceeded buffer");
            }

            if (Options.Echo)
            {
                const std::span<const std::byte> EchoWindow(
                    Buffer.data(),
                    Count);
                std::size_t Written = 0;
                while (Written < EchoWindow.size())
                {
                    const auto WriteWindow = EchoWindow.subspan(Written);
                    const auto Write = co_await Connection->WriteSome(WriteWindow);
                    if (Write.Failure.Failed() || Write.Bytes == 0 ||
                        Write.Bytes > EchoWindow.size() - Written)
                    {
                        throw std::runtime_error("TUIC server echo failed");
                    }
                    Written += Write.Bytes;
                }
            }
            Received += Count;
        }
        (void)Connection->Close();
        if (Options.ExpectedBytes > 0 && Received != Options.ExpectedBytes)
        {
            throw std::runtime_error("TUIC server received incomplete data");
        }
    }

    /**
     * @brief 接受服务端连接并完成一次固定 UDP 回环。
     * @param Stream 服务端业务流。
     * @param AuthStream 服务端认证流。
     * @return 等待认证、接收、回复和关闭结束；失败时抛出异常。
     */
    auto RunUdpServer(
        std::shared_ptr<MemStream> Stream,
        std::shared_ptr<MemStream> AuthStream)
        -> Net::awaitable<void>
    {
        const auto Config = MakeServerConfig(std::move(AuthStream));
        auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
            std::move(Stream),
            Config);
        if (ErrorValue != Error::None || !Connection)
        {
            throw std::runtime_error("TUIC UDP server authentication failed");
        }
        EXPECT_EQ(Request.dst.Port, 443u);
        if (Request.dst.Port != 443u)
        {
            throw std::runtime_error("TUIC UDP server target mismatch");
        }

        Tuic::ReceivedDatagram Packet;
        const auto ReceiveError = co_await Connection->AsyncReceiveDatagram(Packet);
        EXPECT_EQ(ReceiveError, Error::None);
        if (ReceiveError != Error::None)
        {
            throw std::runtime_error("TUIC UDP server receive failed");
        }
        const std::string ReceivedPayload(Packet.Payload.begin(), Packet.Payload.end());
        EXPECT_EQ(ReceivedPayload, "hello udp");
        if (ReceivedPayload != "hello udp")
        {
            throw std::runtime_error("TUIC UDP server payload mismatch");
        }

        std::vector<std::uint8_t> Response(Packet.Payload.rbegin(), Packet.Payload.rend());
        Tuic::DatagramSendRequest Reply{Packet.AssocId, std::move(Packet.Target), std::move(Response)};
        const auto SendError = co_await Connection->AsyncSendDatagram(std::move(Reply));
        EXPECT_EQ(SendError, Error::None);
        if (SendError != Error::None)
        {
            throw std::runtime_error("TUIC UDP server send failed");
        }
        (void)Connection->Close();
    }

    /**
     * @brief 运行指定总字节数的流式回环传输。
     * @param Request 事件循环、流端和发送总量。
     * @return 等待服务端和客户端任务结束。
     */
    auto RunTransferScenario(TuicTransferScenarioRequest Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t BlockSize = 64 * 1024;
        const auto ServerStream = Request.Streams.Server;
        const auto ServerAuthStream = Request.Streams.ServerAuth;
        auto ServerOperation =
            [ServerStream, ServerAuthStream, TotalBytes = Request.TotalBytes]()
            -> Net::awaitable<void>
        {
            co_await RunServer(
                ServerStream,
                ServerAuthStream,
                ServerOptions{TotalBytes, BlockSize, false});
        };
        const auto ServerTask = SpawnTask(
            Request.IoContext.get_executor(),
            ServerOperation());

        const auto ClientAuthStream = Request.Streams.ClientAuth;
        const auto ClientConfigValue = MakeClientConfig(ClientAuthStream);
        const auto Destination = MakeDestination();
        auto [HandshakeError, Client] = co_await Tuic::Connect(
            Request.Streams.Client,
            ClientConfigValue,
            Destination);
        EXPECT_EQ(HandshakeError, Error::None);
        EXPECT_NE(Client, nullptr);
        if (HandshakeError != Error::None || !Client)
        {
            CloseStreams(ServerStream, ServerAuthStream);
            const auto ServerCompleted = co_await WaitTask(ServerTask);
            EXPECT_TRUE(ServerCompleted);
            co_return;
        }

        std::vector<std::uint8_t> Payload(BlockSize, 0x4D);
        const std::span<const std::byte> PayloadWindow(
            reinterpret_cast<const std::byte*>(Payload.data()),
            Payload.size());
        std::size_t Sent = 0;
        std::size_t YieldCount = 0;
        while (Sent < Request.TotalBytes)
        {
            ++YieldCount;
            if (YieldCount % 16 == 0)
            {
                co_await Net::post(
                    Request.IoContext.get_executor(),
                    Net::use_awaitable);
            }
            const auto Chunk = std::min(BlockSize, Request.TotalBytes - Sent);
            const auto WriteWindow = PayloadWindow.first(Chunk);
            std::size_t Written = 0;
            while (Written < Chunk)
            {
                const auto Remaining = WriteWindow.subspan(Written);
                const auto Write = co_await Client->WriteSome(Remaining);
                if (Write.Failure.Failed() || Write.Bytes == 0 ||
                    Write.Bytes > Chunk - Written)
                {
                    break;
                }
                Written += Write.Bytes;
            }
            if (Written < Chunk)
            {
                break;
            }
            Sent += Chunk;
        }
        EXPECT_EQ(Sent, Request.TotalBytes);
        (void)Client->Close();
        const auto ServerCompleted = co_await WaitTask(ServerTask);
        EXPECT_TRUE(ServerCompleted);
    }

    /**
     * @brief 创建流端点并同步运行传输场景。
     * @param IoContext 驱动场景的事件循环。
     * @param TotalBytes 客户端发送总量。
     */
    auto RunTransfer(
        Net::io_context&IoContext,
        const std::size_t TotalBytes)
        -> void
    {
        auto Streams = MakeTuicLoopbackStreams(IoContext.get_executor());
        RunCoroutine(
            IoContext,
            RunTransferScenario(TuicTransferScenarioRequest{
                IoContext, std::move(Streams), TotalBytes}));
    }

    /**
     * @brief 运行一次带回显的 TUIC 吞吐基准连接。
     * @param IoContext 驱动双端连接的事件循环。
     * @param Options 基准总字节数、块大小和其他选项。
     * @return 等待连接、回显和断言结束，返回基准结果报告。
     */
    auto RunBenchConnection(
        Net::io_context&IoContext,
        const BenchOptions&Options)
        -> Net::awaitable<BenchReport>
    {
        auto [ClientMemory, ServerMemory] =
            MakeMemoryPair(IoContext.get_executor());
        auto [ClientAuthMemory, ServerAuthMemory] =
            MakeMemoryPair(IoContext.get_executor());
        const auto ServerStream = std::make_shared<MemStream>(
            std::move(ServerMemory));
        const auto ServerAuthStream = std::make_shared<MemStream>(
            std::move(ServerAuthMemory));
        auto ServerOperation =
            [ServerStream, ServerAuthStream, Options]()
            -> Net::awaitable<void>
        {
            co_await RunServer(
                ServerStream,
                ServerAuthStream,
                ServerOptions{Options.Total, Options.Block, true});
        };
        const auto ServerTask = SpawnTask(
            IoContext.get_executor(),
            ServerOperation());

        const auto ClientAuthStream = std::make_shared<MemStream>(
            std::move(ClientAuthMemory));
        const auto ClientConfigValue = MakeClientConfig(ClientAuthStream);
        const auto Destination = MakeDestination();
        auto [HandshakeError, Client] = co_await Tuic::Connect(
            std::make_shared<MemStream>(std::move(ClientMemory)),
            ClientConfigValue,
            Destination);
        EXPECT_EQ(HandshakeError, Error::None);
        EXPECT_NE(Client, nullptr);
        if (HandshakeError != Error::None || !Client)
        {
            CloseStreams(ServerStream, ServerAuthStream);
            const auto ServerCompleted = co_await WaitTask(ServerTask);
            EXPECT_TRUE(ServerCompleted);
            co_return BenchReport{};
        }

        const auto Result = co_await BenchPrismThroughput(
            *Client,
            *Client,
            Options);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.BytesWritten, Options.Total);
        EXPECT_EQ(Result.BytesRead, Options.Total);
        EXPECT_EQ(Result.Report.Bytes, Options.Total);
        (void)Client->Close();
        const auto ServerCompleted = co_await WaitTask(ServerTask);
        EXPECT_TRUE(ServerCompleted);
        co_return Result.Report;
    }

    /**
     * @brief 依次运行吞吐和延迟基准。
     * @param IoContext 驱动连接的事件循环。
     * @param[out] ThroughputReport 接收吞吐基准报告。
     * @param[out] LatencyReport 接收延迟基准报告。
     * @return 等待两次基准结束。
     */
    auto RunBenchmarks(
        Net::io_context&IoContext,
        BenchReport&ThroughputReport,
        BenchReport&LatencyReport)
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

    /**
     * @brief 运行一次固定载荷的 TUIC 数据报回环。
     * @param Request 事件循环和四条回环流端点。
     * @return 等待认证、数据报发送、接收和服务端任务结束。
     */
    auto RunUdpDatagramScenario(TuicDatagramScenarioRequest Request)
        -> Net::awaitable<void>
    {
        const auto ServerStream = Request.Streams.Server;
        const auto ServerAuthStream = Request.Streams.ServerAuth;
        auto ServerOperation = [ServerStream, ServerAuthStream]()
            -> Net::awaitable<void>
        {
            co_await RunUdpServer(ServerStream, ServerAuthStream);
        };
        const auto ServerTask = SpawnTask(
            Request.IoContext.get_executor(),
            ServerOperation());

        const auto ClientAuthStream = Request.Streams.ClientAuth;
        const auto ClientConfigValue = MakeClientConfig(ClientAuthStream);
        const auto Destination = MakeDestination();
        auto [HandshakeError, Client] = co_await Tuic::Connect(
            Request.Streams.Client,
            ClientConfigValue,
            Destination);
        EXPECT_EQ(HandshakeError, Error::None);
        EXPECT_NE(Client, nullptr);
        if (HandshakeError != Error::None || !Client)
        {
            CloseStreams(ServerStream, ServerAuthStream);
            const auto ServerCompleted = co_await WaitTask(ServerTask);
            EXPECT_TRUE(ServerCompleted);
            co_return;
        }

        const std::string Payload = "hello udp";
        Tuic::DatagramSendRequest RequestPacket{
            0U, Destination, std::vector<std::uint8_t>(Payload.begin(), Payload.end())};
        const auto SendError = co_await Client->AsyncSendDatagram(std::move(RequestPacket));
        EXPECT_EQ(SendError, Error::None);
        if (SendError != Error::None)
        {
            (void)Client->Close();
            CloseStreams(ServerStream, ServerAuthStream);
            const auto ServerCompleted = co_await WaitTask(ServerTask);
            EXPECT_TRUE(ServerCompleted);
            co_return;
        }

        Tuic::ReceivedDatagram Response;
        const auto ReceiveError = co_await Client->AsyncReceiveDatagram(Response);
        EXPECT_EQ(ReceiveError, Error::None);
        EXPECT_EQ(Response.AssocId, 0U);
        const std::string ReceivedPayload(
            Response.Payload.begin(),
            Response.Payload.end());
        EXPECT_EQ(ReceivedPayload, "pdu olleh");
        (void)Client->Close();
        const auto ServerCompleted = co_await WaitTask(ServerTask);
        EXPECT_TRUE(ServerCompleted);
    }

} // namespace
