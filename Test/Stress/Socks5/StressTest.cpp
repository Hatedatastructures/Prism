/**
 * @file StressTest.cpp
 * @brief 检查 SOCKS5 重复连接、并发和分块传输。
 * @details 等待本次启动的所有任务退出。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    using Prism::AsBytes;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存已启动压力协程的完成通知、异常和完成标志。 */
    struct EagerTask final
    {
        /** @brief 任务完成通知通道。 */
        std::shared_ptr<CompletionChannel> Done;
        /** @brief 完成回调记录的异常。 */
        std::shared_ptr<std::exception_ptr> Failure;
        /** @brief 完成回调发布的结束标志。 */
        std::shared_ptr<std::atomic<bool>> Completed;
    };

    /**
     * @brief 立即启动 owning stress operation 并记录 completion。
     * @param Executor 按值接收的任务与通知通道执行器。
     * @param Operation 按值接收并启动的协程。
     * @return 可等待完成、查询标志并传播异常的共享状态。
     */
    auto SpawnEager(Net::any_io_executor Executor, Net::awaitable<void> Operation)
        -> EagerTask
    {
        EagerTask State{std::make_shared<CompletionChannel>(Executor, 1),
                        std::make_shared<std::exception_ptr>(), std::make_shared<std::atomic<bool>>(false)};
        Net::co_spawn(Executor, std::move(Operation),
                      [State](std::exception_ptr ErrorValue)
                      {
                          *State.Failure = ErrorValue;
                          State.Completed->store(true);
                          (void)State.Done->try_send(boost::system::error_code{});
                      });
        return State;
    }

    /**
     * @brief 等待 owning operation 的真实完成并传播异常。
     * @param State 按值接收的任务完成状态。
     * @return 收到完成通知后完成；任务异常重新抛出。
     */
    auto WaitEager(EagerTask State)
        -> Net::awaitable<void>
    {
        (void)co_await State.Done->async_receive(Net::use_awaitable);
        if (*State.Failure)
        {
            std::rethrow_exception(*State.Failure);
        }
    }

    /**
     * @brief 关闭双方载体并等待全部真实 I/O drain。
     * @param Client 按值持有的客户端内存流。
     * @param Server 按值持有的服务端内存流。
     * @return 依次请求关闭并等待两端活动排空后完成。
     */
    auto CloseAndDrainPair(std::shared_ptr<MemStream> Client, std::shared_ptr<MemStream> Server)
        -> Net::awaitable<void>
    {
        const auto ClientClose = Client->Close();
        EXPECT_TRUE(ClientClose);
        const auto ServerClose = Server->Close();
        EXPECT_TRUE(ServerClose);
        const auto ClientDrain = co_await Client->Activity()->Drain();
        EXPECT_TRUE(ClientDrain);
        const auto ServerDrain = co_await Server->Activity()->Drain();
        EXPECT_TRUE(ServerDrain);
    }

    /**
     * @brief 驱动根协程，完成时停止事件循环并重抛异常。
     * @tparam Awaitable 根协程对象类型。
     * @param IoContext 借用并驱动的事件循环。
     * @param Coroutine 按值接收的根协程。
     */
    template <typename Awaitable>
    auto RunCoro(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue)
                      {
                          Exception = ErrorValue;
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 服务端完成 SOCKS5 Accept 并回显任意分块。
     * @param Server 按值持有的服务端内存流。
     * @return 未取得连接时提前完成；否则关闭并等待连接活动排空后完成。
     */
    auto RunEchoServer(std::shared_ptr<MemStream> Server)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Socks5::Accept(Server, Socks5::ServerConfig{});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
            co_return;
        auto Conn = std::move(Accepted->Connection);
        EXPECT_TRUE(Conn);
        if (!Conn)
        {
            co_return;
        }
        EXPECT_EQ(Accepted->RequestValue.Target.Host, "example.com");
        std::array<std::byte, 4096> Buffer{};
        while (true)
        {
            const auto Read = co_await Conn->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size())
            {
                ADD_FAILURE() << "Read exceeded the supplied buffer";
                break;
            }
            if (Read.Bytes != 0U)
            {
                const auto Written =
                    co_await Conn->WriteExact(std::span<const std::byte>(Buffer.data(), Read.Bytes));
                if (Written.Failure.Failed() || Written.Bytes != Read.Bytes)
                {
                    break;
                }
            }
            if (Read.Failure.Failed() || Read.Bytes == 0U)
            {
                break;
            }
        }
        const auto Close = Conn->Close();
        EXPECT_TRUE(Close);
        const auto Drain = co_await Conn->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /** @brief 保存单次 SOCKS5 握手和回显的双端流、载荷及结果。 */
    struct RoundtripRequest final
    {
        /** @brief 客户端内存流。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 服务端内存流。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 请求附带的负载。 */
        std::string Payload;
        /** @brief 接收响应版本和回显长度检查结果的位置。 */
        std::shared_ptr<bool> Success;
    };

    /**
     * @brief 运行一次原始 wire 握手和完整回显。
     * @param Request 按值持有的双端流、负载及结果位置。
     * @return 正常路径等待服务端完成并关闭、排空双端；捕获的父任务异常随后重抛。
     */
    auto RunLoopRoundtrip(RoundtripRequest Request)
        -> Net::awaitable<void>
    {
        auto ServerTask = SpawnEager(Request.Server->Executor(), RunEchoServer(Request.Server));
        std::exception_ptr ParentFailure;
        try
        {
            std::vector<std::uint8_t> Wire{0x05, 0x01, 0x00};
            const std::string Host = "example.com";
            Wire.insert(Wire.end(), {0x05, 0x01, 0x00, 0x03, static_cast<std::uint8_t>(Host.size())});
            Wire.insert(Wire.end(), Host.begin(), Host.end());
            Wire.push_back(0x01);
            Wire.push_back(0xBB);
            Wire.insert(Wire.end(), Request.Payload.begin(), Request.Payload.end());
            const auto Write =
                co_await Request.Client->WriteExact(AsBytes(std::span<const std::uint8_t>(Wire)));
            EXPECT_FALSE(Write.Failure.Failed());
            EXPECT_EQ(Write.Bytes, Wire.size());
            const auto Shutdown = co_await Request.Client->WriteShutdown();
            EXPECT_TRUE(Shutdown);
            if (!Write.Failure.Failed() && Shutdown)
            {
                std::array<std::uint8_t, 12> Response{};
                std::size_t Received = 0;
                while (Received < Response.size())
                {
                    const auto Read = co_await Request.Client->ReadSome(
                        AsBytes(std::span<std::uint8_t>(Response).subspan(Received)));
                    if (Read.Failure.Failed() || Read.Bytes == 0)
                    {
                        break;
                    }
                    Received += Read.Bytes;
                }
                if (Received == Response.size() && Response[0] == Socks5::Version)
                {
                    std::array<std::byte, 4096> Echo{};
                    Received = 0;
                    while (Received < Request.Payload.size())
                    {
                        const auto Read = co_await Request.Client->ReadSome(
                            std::span<std::byte>(Echo.data() + Received, Echo.size() - Received));
                        if (Read.Failure.Failed() || Read.Bytes == 0)
                        {
                            break;
                        }
                        Received += Read.Bytes;
                    }
                    *Request.Success = Received == Request.Payload.size();
                }
            }
        }
        catch (...)
        {
            ParentFailure = std::current_exception();
        }
        co_await WaitEager(std::move(ServerTask));
        co_await CloseAndDrainPair(Request.Client, Request.Server);
        if (ParentFailure)
        {
            std::rethrow_exception(ParentFailure);
        }
    }

    /**
     * @brief 运行循环压力场景的一次 owning client/server pair。
     * @param IoContext 借用并驱动的事件循环。
     * @param Payload 同步借用并复制的请求负载。
     * @return 响应版本及回显长度检查是否通过；根协程异常由驱动器重抛。
     */
    auto RunOneRound(Net::io_context& IoContext, const std::string& Payload)
        -> bool
    {
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        auto Client = std::make_shared<MemStream>(std::move(ClientMemory));
        auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
        auto Success = std::make_shared<bool>(false);
        RunCoro(IoContext, RunLoopRoundtrip(RoundtripRequest{Client, Server, Payload, Success}));
        return *Success;
    }

    /**
     * @brief 并发服务端完成单次短回显。
     * @param Server 按值持有的服务端内存流。
     * @param Payload 按值接收的预期负载。
     * @return 未取得连接时提前完成；否则关闭并等待连接活动排空后完成。
     */
    auto RunConcurrentServer(std::shared_ptr<MemStream> Server, std::string Payload)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Socks5::Accept(Server, Socks5::ServerConfig{});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
            co_return;
        auto Conn = std::move(Accepted->Connection);
        EXPECT_TRUE(Conn);
        if (!Conn)
        {
            co_return;
        }
        std::array<std::byte, 128> Buffer{};
        const auto Read = co_await Conn->ReadExact(std::span<std::byte>(Buffer.data(), Payload.size()));
        if (Read.Failure.Failed())
            EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_LE(Read.Bytes, Buffer.size());
        if (Read.Bytes <= Buffer.size())
        {
            EXPECT_EQ(std::string(reinterpret_cast<const char*>(Buffer.data()), Read.Bytes), Payload);
            const auto Written = co_await Conn->WriteExact(std::span<const std::byte>(Buffer.data(), Read.Bytes));
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Read.Bytes);
        }
        const auto Close = Conn->Close();
        EXPECT_TRUE(Close);
        const auto Drain = co_await Conn->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /** @brief 保存并发客户端的流、载荷和成功计数。 */
    struct ConcurrentClientRequest final
    {
        /** @brief 客户端内存流。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 请求附带的负载。 */
        std::string Payload;
        /** @brief 收到预期长度回显时增加的共享计数。 */
        std::shared_ptr<std::atomic<int>> Success;
    };

    /**
     * @brief 并发客户端完成一次 raw wire 握手和回显。
     * @param Request 按值持有的客户端流、负载和成功计数。
     * @return 写入或读取失败时提前完成；收到预期长度的回显时增加计数。
     */
    auto RunConcurrentClient(ConcurrentClientRequest Request)
        -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> Wire{0x05, 0x01, 0x00};
        const std::string Host = "example.com";
        Wire.insert(Wire.end(), {0x05, 0x01, 0x00, 0x03, static_cast<std::uint8_t>(Host.size())});
        Wire.insert(Wire.end(), Host.begin(), Host.end());
        Wire.push_back(0x01);
        Wire.push_back(0xBB);
        Wire.insert(Wire.end(), Request.Payload.begin(), Request.Payload.end());
        const auto Write = co_await Request.Client->WriteExact(AsBytes(std::span<const std::uint8_t>(Wire)));
        const auto Shutdown = co_await Request.Client->WriteShutdown();
        if (Write.Failure.Failed() || Write.Bytes != Wire.size() || !Shutdown)
        {
            co_return;
        }
        std::array<std::uint8_t, 12> Response{};
        std::size_t Received = 0;
        while (Received < Response.size())
        {
            const auto Read = co_await Request.Client->ReadSome(
                AsBytes(std::span<std::uint8_t>(Response).subspan(Received)));
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
            Received += Read.Bytes;
        }
        if (Received != Response.size())
        {
            co_return;
        }
        std::array<std::byte, 128> Echo{};
        Received = 0;
        while (Received < Request.Payload.size())
        {
            const auto Read = co_await Request.Client->ReadSome(
                std::span<std::byte>(Echo.data() + Received, Echo.size() - Received));
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
            Received += Read.Bytes;
        }
        if (Received == Request.Payload.size())
        {
            Request.Success->fetch_add(1);
        }
    }

    /** @brief 持有一组并发客户端、服务端流及其任务。 */
    struct ConcurrentTask final
    {
        /** @brief 待回收的客户端流。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 待回收的服务端流。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 服务端任务完成状态。 */
        EagerTask ServerTask;
        /** @brief 客户端任务完成状态。 */
        EagerTask ClientTask;
    };

    /** @brief 保存并发连接场景的事件循环、载荷和成功计数。 */
    struct ConcurrentRunRequest final
    {
        /** @brief 借用的事件循环，须保持至协程结束。 */
        Net::io_context& IoContext;
        /** @brief 客户端成功计数。 */
        std::shared_ptr<std::atomic<int>> Success;
        /** @brief 复制给各客户端和服务端的负载。 */
        std::string Payload;
    };

    /**
     * @brief 运行 32 路并发，最多等待 10 秒观察成功计数后回收任务。
     * @param Request 按值接收的场景参数；事件循环引用须保持至协程结束。
     * @return 检查成功数并依次等待任务及关闭、排空流后完成。
     * @note 10 秒只限制成功计数轮询，后续任务等待没有该截止时间。
     */
    auto RunConcurrent32(ConcurrentRunRequest Request)
        -> Net::awaitable<void>
    {
        std::vector<ConcurrentTask> Tasks;
        Tasks.reserve(32);
        for (int Index = 0; Index < 32; ++Index)
        {
            auto [ClientMemory, ServerMemory] = MakeMemoryPair(Request.IoContext.get_executor());
            auto Client = std::make_shared<MemStream>(std::move(ClientMemory));
            auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
            auto ServerTask = SpawnEager(Server->Executor(), RunConcurrentServer(Server, Request.Payload));
            auto ClientTask = SpawnEager(
                Client->Executor(),
                RunConcurrentClient(ConcurrentClientRequest{Client, Request.Payload, Request.Success}));
            Tasks.push_back(ConcurrentTask{std::move(Client), std::move(Server), std::move(ServerTask),
                                           std::move(ClientTask)});
        }

        Net::steady_timer Timer(Request.IoContext);
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (Request.Success->load() < 32 && std::chrono::steady_clock::now() < Deadline)
        {
            Timer.expires_after(std::chrono::milliseconds(1));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        EXPECT_EQ(Request.Success->load(), 32);
        for (auto& Task : Tasks)
        {
            co_await WaitEager(std::move(Task.ClientTask));
            co_await WaitEager(std::move(Task.ServerTask));
            co_await CloseAndDrainPair(Task.Client, Task.Server);
        }
    }

    /** @brief 记录压力传输的接收字节和两端结束状态。 */
    struct TransferState final
    {
        /** @brief 服务端发布的实际接收字节数。 */
        std::atomic<std::size_t> ReceivedBytes{0};
        /** @brief 客户端写半关闭是否成功。 */
        std::atomic<bool> ClientWriteShutdown{false};
        /** @brief 服务端读取是否以 EOF 结束。 */
        std::atomic<bool> ServerReadEof{false};
        /** @brief 服务端是否观察到非 EOF 错误、超量或零进展。 */
        std::atomic<bool> ServerReadError{false};
    };

    /** @brief 保存压力传输的双端流、数据规模和共享状态。 */
    struct TransferRequest final
    {
        /** @brief 借用的事件循环，须保持至协程结束。 */
        Net::io_context& IoContext;
        /** @brief 客户端内存流。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 服务端内存流。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 场景计划发送的总字节数。 */
        std::size_t Total;
        /** @brief 客户端发送和服务端读取的块大小。 */
        std::size_t Chunk;
        /** @brief 共享传输观察结果。 */
        std::shared_ptr<TransferState> State;
    };

    /** @brief 保存压力传输服务端的流、数据规模和共享状态。 */
    struct TransferServerRequest final
    {
        /** @brief 服务端内存流。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 预期接收的字节上限。 */
        std::size_t Total;
        /** @brief 服务端读取缓冲大小。 */
        std::size_t Chunk;
        /** @brief 接收实际字节数和终态的共享状态。 */
        std::shared_ptr<TransferState> State;
    };

    /**
     * @brief 服务端接收压力负载并发布真实字节计数。
     * @param Transfer 按值持有的服务端流、规模和结果状态。
     * @return 未取得连接时提前完成；否则记录读取终态并关闭、排空连接后完成。
     */
    auto RunTransferServer(TransferServerRequest Transfer)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Socks5::Accept(Transfer.Server, Socks5::ServerConfig{});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
            co_return;
        auto Conn = std::move(Accepted->Connection);
        EXPECT_TRUE(Conn);
        if (!Conn)
        {
            co_return;
        }
        std::vector<std::byte> Buffer(Transfer.Chunk);
        std::size_t ReceivedTotal = 0;
        bool ReadEof = false;
        bool ReadError = false;
        while (true)
        {
            const auto Read = co_await Conn->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size() || ReceivedTotal > Transfer.Total ||
                Read.Bytes > Transfer.Total - ReceivedTotal)
            {
                ReadError = true;
                break;
            }
            if (!std::all_of(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Read.Bytes),
                             [](const std::byte Value) { return Value == std::byte{0xAB}; }))
            {
                ReadError = true;
                break;
            }
            ReceivedTotal += Read.Bytes;
            if (Read.Failure.Failed())
            {
                ReadEof = Read.Failure.Code == Prism::Fault::Code::Eof;
                ReadError = !ReadEof;
                break;
            }
            if (Read.Bytes == 0)
            {
                ReadError = true;
                break;
            }
        }
        Transfer.State->ReceivedBytes.store(ReceivedTotal);
        Transfer.State->ServerReadEof.store(ReadEof);
        Transfer.State->ServerReadError.store(ReadError);
        const auto Close = Conn->Close();
        EXPECT_TRUE(Close);
        const auto Drain = co_await Conn->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /**
     * @brief 驱动分块发送并等待 server completion。
     * @param Request 按值接收的双端流、规模和状态；事件循环引用须保持至协程结束。
     * @return 正常路径等待服务端完成并关闭、排空双端；捕获的父任务异常随后重抛。
     * @note 服务端 10 秒内未完成时先请求关闭双端，再继续等待任务。
     */
    auto RunTransfer4Mb(TransferRequest Request)
        -> Net::awaitable<void>
    {
        auto ServerTask = SpawnEager(Request.Server->Executor(),
                                     RunTransferServer(TransferServerRequest{Request.Server, Request.Total,
                                                                             Request.Chunk, Request.State}));
        std::exception_ptr ParentFailure;
        try
        {
            std::vector<std::uint8_t> Wire{0x05, 0x01, 0x00};
            const std::string Host = "example.com";
            Wire.insert(Wire.end(), {0x05, 0x01, 0x00, 0x03, static_cast<std::uint8_t>(Host.size())});
            Wire.insert(Wire.end(), Host.begin(), Host.end());
            Wire.push_back(0x01);
            Wire.push_back(0xBB);
            const auto HandshakeWrite =
                co_await Request.Client->WriteExact(AsBytes(std::span<const std::uint8_t>(Wire)));
            EXPECT_EQ(HandshakeWrite.Bytes, Wire.size());
            EXPECT_FALSE(HandshakeWrite.Failure.Failed());
            std::array<std::uint8_t, 12> Response{};
            std::size_t Received = 0;
            while (Received < Response.size())
            {
                const auto Read = co_await Request.Client->ReadSome(
                    AsBytes(std::span<std::uint8_t>(Response).subspan(Received)));
                Received += Read.Bytes;
                if (Read.Failure.Failed() || Read.Bytes == 0)
                {
                    break;
                }
            }
            std::vector<std::byte> ChunkBuffer(Request.Chunk, std::byte{0xAB});
            for (std::size_t Sent = 0; Sent < Request.Total; Sent += Request.Chunk)
            {
                const auto Write =
                    co_await Request.Client->WriteExact(std::span<const std::byte>(ChunkBuffer));
                if (Write.Failure.Failed() || Write.Bytes != ChunkBuffer.size())
                {
                    break;
                }
            }
            const auto Shutdown = co_await Request.Client->WriteShutdown();
            Request.State->ClientWriteShutdown.store(static_cast<bool>(Shutdown));
            EXPECT_TRUE(Shutdown);
        }
        catch (...)
        {
            ParentFailure = std::current_exception();
        }

        Net::steady_timer Timer(Request.IoContext);
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!ServerTask.Completed->load() && std::chrono::steady_clock::now() < Deadline)
        {
            Timer.expires_after(std::chrono::milliseconds(1));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        EXPECT_TRUE(ServerTask.Completed->load());
        if (!ServerTask.Completed->load())
        {
            const auto ClientClose = Request.Client->Close();
            EXPECT_TRUE(ClientClose);
            const auto ServerClose = Request.Server->Close();
            EXPECT_TRUE(ServerClose);
        }
        co_await WaitEager(std::move(ServerTask));
        co_await CloseAndDrainPair(Request.Client, Request.Server);
        if (ParentFailure)
        {
            std::rethrow_exception(ParentFailure);
        }
    }

    TEST(Socks5Stress, ConnectLoopNoLeak)
    {
        constexpr int Rounds = 300;
        const std::string Payload = "stress-payload";
        int OkCount = 0;
        for (int Index = 0; Index < Rounds; ++Index)
        {
            Net::io_context IoContext;
            if (RunOneRound(IoContext, Payload))
            {
                ++OkCount;
            }
        }
        EXPECT_EQ(OkCount, Rounds);
    }

    TEST(Socks5Stress, Concurrent32)
    {
        Net::io_context IoContext;
        auto Success = std::make_shared<std::atomic<int>>(0);
        RunCoro(IoContext, RunConcurrent32(ConcurrentRunRequest{IoContext, Success, "concurrent-payload"}));
        EXPECT_EQ(Success->load(), 32);
    }

    TEST(Socks5Stress, Transfer4MB)
    {
        Net::io_context IoContext;
        constexpr std::size_t Total = 4 * 1024 * 1024;
        constexpr std::size_t Chunk = 64 * 1024;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        auto Client = std::make_shared<MemStream>(std::move(ClientMemory));
        auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
        auto State = std::make_shared<TransferState>();
        RunCoro(IoContext, RunTransfer4Mb(TransferRequest{IoContext, Client, Server, Total, Chunk, State}));
        EXPECT_EQ(State->ReceivedBytes.load(), Total);
        EXPECT_TRUE(State->ClientWriteShutdown.load());
        EXPECT_TRUE(State->ServerReadEof.load());
        EXPECT_FALSE(State->ServerReadError.load());
    }
}
