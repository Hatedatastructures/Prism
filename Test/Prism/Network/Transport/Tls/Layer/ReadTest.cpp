/** @file ReadTest.cpp @brief 已暂存 TLS record 的批量读取。 */
#include <Prism/Network/Transport/Detail/TlsPlane.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <filesystem>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <thread>
#include <vector>

#include "../Retire/TlsAccess.hpp"
#include "../Retire/TlsAct.hpp"

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 模拟短写并允许测试控制 socket 等待和取消。 */
    struct ShortWriteSocket final
    {
        /** @brief 执行真实写入的借用套接字。 */
        Net::ip::tcp::socket& Socket;

        /** @brief 等待期间发出取消的借用信号。 */
        Net::cancellation_signal& Signal;

        /** @brief 用于模拟等待写入就绪的计时器。 */
        Net::steady_timer Timer;

        /** @brief 已调用 write_some 的次数。 */
        std::size_t Calls{0};

        /** @brief 是否已开始异步等待。 */
        bool WaitStarted{false};

        /** @brief 取消时是否模拟等待成功完成。 */
        bool ReadyOnCancel{false};

        /**
         * @brief 首次最多写入 4096 字节，后续按测试设置模拟阻塞或写入。
         * @param Bytes 调用期间借用的待写缓冲。
         * @param[out] Error 接收底层写入错误或模拟的 would_block。
         * @return 实际写入字节数；模拟阻塞时为零。
         */
        auto write_some(Net::const_buffer Bytes, boost::system::error_code& Error)
            -> std::size_t
        {
            if (Calls++ == 0)
                return Socket.write_some(Net::buffer(Bytes, 4096), Error);
            if (ReadyOnCancel && Calls > 2U)
                return Socket.write_some(Bytes, Error);
            Error = Net::error::would_block;
            return 0;
        }

        /**
         * @brief 安排取消并模拟等待结果。
         * @tparam Token Asio 完成令牌的类型。
         * @param 1 等待类型，本替身不使用。
         * @param Completion 接收等待结果的完成令牌。
         * @return 完成令牌对应的发起结果。
         * @details 替身须保持有效直至完成处理返回。
         */
        template <typename Token>
        auto async_wait(Net::socket_base::wait_type, Token&& Completion)
        {
            WaitStarted = true;
            if (ReadyOnCancel)
            {
                return Net::async_initiate<Token, void(boost::system::error_code)>(
                    [this](auto Handler)
                    {
                        Net::post(Socket.get_executor(),
                            [this, Handler = std::move(Handler)]() mutable
                            {
                                Signal.emit(Net::cancellation_type::all);
                                std::move(Handler)(boost::system::error_code{});
                            });
                    },
                    Completion);
            }
            Net::post(Socket.get_executor(), [this] { Signal.emit(Net::cancellation_type::all); });
            return Timer.async_wait(std::forward<Token>(Completion));
        }
    };

    /**
     * @brief 发布一次执行器切换后发出取消信号。
     * @param Executor 发布任务所用的执行器。
     * @param Signal 借用的取消信号，须保持有效直至任务完成。
     * @return 等待结束表示取消信号已发出。
     */
    auto CancelWrite(Net::any_io_executor Executor, Net::cancellation_signal& Signal)
        -> Net::awaitable<void>
    {
        co_await Net::post(Executor, Net::use_awaitable);
        Signal.emit(Net::cancellation_type::all);
    }

    /**
     * @brief 检查空闲缓冲已释放，再从客户端发送一个字节。
     * @param Executor 发布检查所用的执行器。
     * @param Client 借用的客户端 TLS 流，须保持有效直至任务完成。
     * @param Plane 借用的数据面，须保持有效直至任务完成。
     * @return 等待结束表示缓冲检查及字节发送完成；写入失败时抛出异常。
     */
    auto CheckIdleAndSend(Net::any_io_executor Executor, Prism::Transport::TlsStream& Client,
        Prism::Transport::Detail::TlsPlane& Plane)
        -> Net::awaitable<void>
    {
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_TRUE(Prism::Transport::Detail::TlsAccess::IdleBuffersReleased(Plane));
        const std::array<std::byte, 1> Payload{std::byte{42}};
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Payload), Net::use_awaitable), 1U);
    }

    /**
     * @brief 持续读取直至填满缓冲区。
     * @param Plane 借用的数据面。
     * @param Bytes 借用的目标缓冲区。
     * @return 等待读满后交付字节数；读失败、零进度或返回长度越界时抛出异常。
     * @note 数据面和缓冲区须保持有效直至任务完成。
     */
    auto ReadComplete(Prism::Transport::ByteStream& Plane, std::span<std::byte> Bytes)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Read = co_await Plane.ReadSome(Bytes.subspan(Offset));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Bytes.size() - Offset)
                throw std::runtime_error("TLS bulk read failed");
            Offset += Read.Bytes;
        }
        co_return Offset;
    }

    /**
     * @brief 并发写入数据面和读取客户端，检查收到的明文。
     * @param Plane 借用的数据面，须保持有效直至任务完成。
     * @param Client 借用的客户端 TLS 流，须保持有效直至任务完成。
     * @param Payload 借用的期望明文，须保持有效且不变直至任务完成。
     * @return 等待结束表示写入、读取和内容断言完成；读取异常通过协程传播。
     */
    auto CheckPlaneWrite(Prism::Transport::ByteStream& Plane, Prism::Transport::TlsStream& Client,
        std::span<const std::byte> Payload)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Payload.size());
        const auto [Written, Read] = co_await (
            Plane.WriteSome(Payload) && Net::async_read(Client, Net::buffer(Received), Net::use_awaitable));
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_EQ(Written.Bytes, Payload.size());
        EXPECT_EQ(Read, Payload.size());
        EXPECT_TRUE(std::equal(Received.begin(), Received.end(), Payload.begin()));
    }

    /**
     * @brief 检查部分消费暂存密文时空闲清理不会丢失剩余输入。
     * @param Plane 借用的 TLS 数据面，须保持有效直至任务完成。
     * @param Client 借用的客户端流，须保持有效直至任务完成。
     * @param Socket 借用的服务端套接字，须保持有效直至任务完成。
     * @return 等待结束表示密文暂存、分段读取及内容断言完成；异步失败时抛出异常。
     */
    auto CheckPartialStagedInput(Prism::Transport::Detail::TlsPlane& Plane,
        Prism::Transport::TlsStream& Client, Net::ip::tcp::socket& Socket)
        -> Net::awaitable<void>
    {
        constexpr std::size_t RecordBytes = 16U * 1024U;
        constexpr std::size_t CipherRecordBytes = RecordBytes + 22U;
        std::vector<std::byte> Payload(4U * RecordBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Payload), Net::use_awaitable),
            Payload.size());
        std::vector<std::byte> Ciphertext(4U * CipherRecordBytes);
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Ciphertext), Net::use_awaitable),
            Ciphertext.size());
        Prism::Transport::Detail::TlsAccess::Stage(Plane, Ciphertext);
        std::vector<std::byte> Received(Payload.size());
        const auto First = co_await Plane.ReadSome(std::span<std::byte>(Received).first(1U));
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_TRUE(Prism::Transport::Detail::TlsAccess::HasStagedInput(Plane));
        EXPECT_GT(Prism::Transport::Detail::TlsAccess::InputTailCapacity(Plane), 0U);
        Prism::Transport::Detail::TlsAccess::ReleaseIdle(Plane);
        EXPECT_GT(Prism::Transport::Detail::TlsAccess::InputTailCapacity(Plane), 0U);
        EXPECT_EQ(co_await ReadComplete(Plane, std::span<std::byte>(Received).subspan(1U)),
            Payload.size() - 1U);
        EXPECT_EQ(Received, Payload);
    }

    /**
     * @brief 验证读取等待期间的写入、分配失败及空闲聚合回收。
     * @param Plane 借用的读写数据面，须保持有效直至任务完成。
     * @param Client 借用的客户端流，须保持有效直至任务完成。
     * @param DataPlane 同一 TLS 数据面的内部状态，须保持有效直至任务完成。
     * @return 等待结束表示写入、空闲计时和恢复读取所需的发送完成；异步失败时抛出异常。
     */
    auto CheckWriteWhileReadWaits(Prism::Transport::ByteStream& Plane, Prism::Transport::TlsStream& Client,
        Prism::Transport::Detail::TlsPlane& DataPlane)
        -> Net::awaitable<void>
    {
        co_await Net::post(Plane.Executor(), Net::use_awaitable);
        const bool Injected = Prism::Transport::Detail::TlsAccess::InjectIdleAllocationFailure(DataPlane);
        EXPECT_TRUE(Injected);
        EXPECT_EQ(Prism::Transport::Detail::TlsAccess::AggregateCapacity(DataPlane), 0U);
        std::vector<std::byte> Payload(32U * 1024U, std::byte{17});
        co_await CheckPlaneWrite(Plane, Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsAccess::AggregateCapacity(DataPlane), Payload.size());
        Net::steady_timer Idle(Plane.Executor());
        Idle.expires_after(std::chrono::seconds(1));
        co_await Idle.async_wait(Net::use_awaitable);
        co_await CheckPlaneWrite(Plane, Client, Payload);
        Idle.expires_after(std::chrono::milliseconds(1250));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_GE(Prism::Transport::Detail::TlsAccess::AggregateCapacity(DataPlane), Payload.size());
        Idle.expires_after(std::chrono::seconds(3));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_EQ(Prism::Transport::Detail::TlsAccess::AggregateCapacity(DataPlane), 0U);
        const std::array<std::byte, 1> Next{std::byte{43}};
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Next), Net::use_awaitable), 1U);
    }

    /**
     * @brief 验证空闲读取期间写入后仍能取消读取。
     * @param Plane 借用的 TLS 数据面，须保持有效直至任务完成。
     * @param Client 借用的客户端流，须保持有效直至任务完成。
     * @return 等待结束表示写入及取消读取结果检查完成；异步失败时抛出异常。
     */
    auto CheckCancelAfterIdleWrite(Prism::Transport::Detail::TlsPlane& Plane,
        Prism::Transport::TlsStream& Client)
        -> Net::awaitable<void>
    {
        const auto Executor = Plane.Executor();
        Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)> Done(Executor, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        std::array<std::byte, 1> Received{};
        Net::co_spawn(Executor, Plane.ReadSome(Received),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                {
                    Error = Failure;
                    (void)Done.try_send(boost::system::error_code{}, Result);
                }));
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        const std::vector<std::byte> Payload(32U * 1024U, std::byte{61});
        co_await CheckPlaneWrite(Plane, Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsAccess::AggregateCapacity(Plane), Payload.size());
        Cancellation.emit(Net::cancellation_type::all);
        const auto Read = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
    }

    /** @brief 保存测试接收的 TLS 字节和错误。 */
    struct ReceivedTls final
    {
        /** @brief 到达首次读取错误前累计收到的字节。 */
        std::vector<std::byte> Bytes;

        /** @brief 结束读取循环的原生错误，包括 EOF。 */
        boost::system::error_code Error;
    };

    /**
     * @brief 持续读取客户端 TLS 明文，直到出现错误。
     * @param Client 借用的 TLS 流，须保持有效直至任务完成。
     * @return 等待结束后交付已读字节及结束循环的错误。
     */
    auto ReadToEnd(Prism::Transport::TlsStream& Client)
        -> Net::awaitable<ReceivedTls>
    {
        ReceivedTls Result;
        std::array<std::byte, 16384> Buffer{};
        while (!Result.Error)
        {
            const auto Count = co_await Client.async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            Result.Bytes.insert(Result.Bytes.end(), Buffer.begin(), Buffer.begin() + Count);
        }
        co_return Result;
    }

    /**
     * @brief 持续读取原始套接字，直到出现错误。
     * @param Socket 借用的套接字，须保持有效直至任务完成。
     * @return 等待结束后交付已读字节及结束循环的错误。
     */
    auto ReadRawToEnd(Net::ip::tcp::socket& Socket)
        -> Net::awaitable<ReceivedTls>
    {
        ReceivedTls Result;
        std::array<std::byte, 16384> Buffer{};
        while (!Result.Error)
        {
            const auto Count = co_await Socket.async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            Result.Bytes.insert(Result.Bytes.end(), Buffer.begin(), Buffer.begin() + Count);
        }
        co_return Result;
    }

    /**
     * @brief 冲刷返回后请求 socket 写半关闭。
     * @param Plane 借用的 TLS 数据面。
     * @param Socket 借用的底层套接字。
     * @return 等待冲刷及半关闭请求结束后交付冲刷结果；半关闭错误不计入结果。
     * @note 数据面和套接字须保持有效直至任务完成。
     */
    auto FlushAndClose(Prism::Transport::Detail::TlsPlane& Plane, Net::ip::tcp::socket& Socket)
        -> Net::awaitable<Prism::IoResult>
    {
        const auto Result = co_await Prism::Transport::Detail::TlsAccess::Flush(Plane);
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        co_return Result;
    }

    /**
     * @brief 验证恢复冲刷不会重复发送已交付前缀。
     * @param Executor 驱动回环连接和测试协程的执行器。
     * @return 等待结束表示冲刷、内容及关闭排空断言完成；准备或异步失败时抛出异常。
     */
    auto CheckResumedFlush(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.open(Net::ip::tcp::v4());
        ClientSocket.set_option(Net::socket_base::receive_buffer_size(4096));
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        ServerLeaf->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf),
            ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf),
            ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Server, ServerLeaf);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsPlane*>(Plane.get());
        if (!DataPlane)
            throw std::runtime_error("TLS takeover failed");
        ServerLeaf->NativeSocket().non_blocking(true);
        std::vector<std::byte> Payload(64U * 1024U);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        constexpr std::size_t Prefix = 4096;
        EXPECT_EQ(co_await Net::async_write(ServerLeaf->NativeSocket(), Net::buffer(Payload.data(), Prefix),
                      Net::use_awaitable),
            Prefix);
        Prism::Transport::Detail::TlsAccess::SeedAggregate(*DataPlane, Payload, Prefix);
        const auto [Second, Received] = co_await (FlushAndClose(*DataPlane, ServerLeaf->NativeSocket()) &&
            ReadRawToEnd(ClientLeaf->NativeSocket()));
        EXPECT_FALSE(Second.Failure.Failed());
        EXPECT_EQ(Second.Bytes, Payload.size() - Prefix);
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_EQ(Received.Bytes.size(), Payload.size());
        EXPECT_TRUE(Received.Bytes == Payload);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

    /**
     * @brief 验证部分写入取消后的重试、关闭及对端收到的前缀。
     * @param Executor 驱动回环连接和测试协程的执行器。
     * @return 等待结束表示取消、内容及关闭排空断言完成；准备或异步失败时抛出异常。
     */
    auto CheckCanceledWrite(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        ServerLeaf->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf),
            ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf),
            ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Server, ServerLeaf);
        if (!Plane)
            throw std::runtime_error("TLS takeover failed");
        std::vector<std::byte> Payload(8U * 1024U * 1024U);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        Net::cancellation_signal Signal;
        const auto Written = co_await (Net::co_spawn(Executor, Plane->WriteSome(Payload),
                                           Net::bind_cancellation_slot(Signal.slot(), Net::use_awaitable)) &&
            CancelWrite(Executor, Signal));
        EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_GT(Written.Bytes, 0U);
        EXPECT_LT(Written.Bytes, Payload.size());
        const auto Retry =
            co_await Plane->WriteSome(std::span<const std::byte>(Payload).subspan(Written.Bytes));
        EXPECT_TRUE(Retry.Failure.Failed());
        EXPECT_EQ(Retry.Bytes, 0U);
        const auto [Shutdown, Received] = co_await (Plane->ShutdownWrite() && ReadToEnd(*Client));
        EXPECT_TRUE(Shutdown.has_value());
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_EQ(Received.Bytes.size(), Written.Bytes);
        EXPECT_TRUE(Received.Bytes.size() <= Payload.size() &&
            std::equal(Received.Bytes.begin(), Received.Bytes.end(), Payload.begin()));
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

    /**
     * @brief 验证短写后取消冲刷、关闭通知和反向读取。
     * @param Executor 驱动回环连接和测试协程的执行器。
     * @param ReadyOnCancel 为 true 时模拟取消与等待就绪同时发生。
     * @return 等待结束表示冲刷、传输和关闭排空断言完成；准备或异步失败时抛出异常。
     */
    auto CheckMockCanceledFlush(Net::any_io_executor Executor, bool ReadyOnCancel)
        -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        if (!SSL_CTX_set_min_proto_version(ServerContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_min_proto_version(ClientContext.native_handle(), TLS1_3_VERSION))
            throw std::runtime_error("TLS 1.3 setup failed");
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf),
            ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf),
            ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Server, ServerLeaf);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsPlane*>(Plane.get());
        if (!DataPlane)
            throw std::runtime_error("TLS takeover failed");
        std::vector<std::byte> Payload(16384);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        const auto CipherBytes = Prism::Transport::Detail::TlsAccess::Encode(*DataPlane, Payload);
        Net::cancellation_signal Signal;
        ShortWriteSocket Mock{ServerLeaf->NativeSocket(), Signal, Net::steady_timer(Executor)};
        Mock.ReadyOnCancel = ReadyOnCancel;
        Mock.Timer.expires_at(Net::steady_timer::time_point::max());
        const auto First =
            co_await Net::co_spawn(Executor, Prism::Transport::Detail::TlsAccess::FlushWith(*DataPlane, Mock),
                Net::bind_cancellation_slot(Signal.slot(), Net::use_awaitable));
        EXPECT_TRUE(Mock.WaitStarted);
        EXPECT_EQ(Mock.Calls, 2U);
        EXPECT_EQ(First.Bytes, 4096U);
        EXPECT_LT(First.Bytes, CipherBytes);
        EXPECT_EQ(First.Failure.Code, Prism::Fault::Code::Canceled);
        Prism::Transport::Detail::TlsAccess::ReleaseIdle(*DataPlane);
        EXPECT_TRUE(Prism::Transport::Detail::TlsAccess::HasPendingOutput(*DataPlane));
        EXPECT_TRUE(Prism::Transport::Detail::TlsAccess::GenerateShutdown(*DataPlane));
        const std::array<std::byte, 1> Reverse{std::byte{0x55}};
        EXPECT_EQ(co_await Net::async_write(*Client, Net::buffer(Reverse), Net::use_awaitable),
            Reverse.size());
        std::array<std::byte, 23> ReverseCiphertext{};
        EXPECT_EQ(co_await Net::async_read(ServerLeaf->NativeSocket(), Net::buffer(ReverseCiphertext),
                      Net::use_awaitable),
            ReverseCiphertext.size());
        EXPECT_TRUE(Prism::Transport::Detail::TlsAccess::FeedInput(*DataPlane, ReverseCiphertext));
        const auto [Shutdown, Received] = co_await (Plane->ShutdownWrite() && ReadToEnd(*Client));
        EXPECT_TRUE(Shutdown.has_value());
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_TRUE(Received.Bytes == Payload);
        std::array<std::byte, 1> ReverseReceived{};
        const auto ReverseResult = co_await Plane->ReadSome(ReverseReceived);
        EXPECT_FALSE(ReverseResult.Failure.Failed());
        EXPECT_EQ(ReverseResult.Bytes, Reverse.size());
        EXPECT_EQ(ReverseReceived, Reverse);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

    /**
     * @brief 逐字节读取并检查缓冲中的明文。
     * @param Plane 借用的数据面，须保持有效直至任务完成。
     * @param Expected 借用的期望明文，须保持有效且不变直至任务完成。
     * @return 等待结束表示各字节均已读取并检查；读取失败或长度异常时抛出异常。
     */
    auto CheckBufferedReadBurst(Prism::Transport::ByteStream& Plane, std::span<const std::byte> Expected)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < Expected.size(); ++Index)
        {
            std::array<std::byte, 1> Value{};
            const auto Read = co_await Plane.ReadSome(Value);
            if (Read.Failure.Failed() || Read.Bytes != 1U)
            {
                throw std::runtime_error("Buffered TLS read " + std::to_string(Index) + " failed with " +
                    std::to_string(static_cast<int>(Read.Failure.Code)));
            }
            EXPECT_EQ(Value[0], Expected[Index]);
        }
    }

    /**
     * @brief 验证暂存记录、空闲回收、读写及数据面销毁。
     * @param Executor 驱动回环连接和测试协程的执行器。
     * @return 等待结束表示场景及关闭排空断言完成；准备或异步失败时抛出异常。
     */
    auto CheckStagedRecords(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        if (!SSL_CTX_set_min_proto_version(ServerContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_min_proto_version(ClientContext.native_handle(), TLS1_3_VERSION))
            throw std::runtime_error("TLS 1.3 setup failed");
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf),
            ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf),
            ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Server, ServerLeaf);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsPlane*>(Plane.get());
        if (!DataPlane)
            throw std::runtime_error("TLS takeover failed");

        constexpr std::size_t RecordBytes = 16U * 1024U;
        constexpr std::size_t CipherRecordBytes = RecordBytes + 22U;
        std::vector<std::byte> Payload(2U * RecordBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        EXPECT_EQ(co_await Net::async_write(*Client, Net::buffer(Payload), Net::use_awaitable),
            Payload.size());
        std::vector<std::byte> Ciphertext(2U * CipherRecordBytes);
        EXPECT_EQ(
            co_await Net::async_read(ServerLeaf->NativeSocket(), Net::buffer(Ciphertext), Net::use_awaitable),
            Ciphertext.size());
        Prism::Transport::Detail::TlsAccess::Stage(*DataPlane, Ciphertext);
        std::vector<std::byte> Received(Payload.size());
        const auto First = co_await Plane->ReadSome(Received);
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Bytes, Payload.size());
        auto Total = First.Bytes;
        while (Total < Received.size())
        {
            const auto Next = co_await Plane->ReadSome(std::span<std::byte>(Received).subspan(Total));
            if (Next.Failure.Failed() || Next.Bytes == 0)
                throw std::runtime_error("TLS staged read failed");
            Total += Next.Bytes;
        }
        EXPECT_EQ(Received, Payload);
        constexpr std::size_t BurstBytes = 128U;
        const auto Burst = std::span<const std::byte>(Payload).first(BurstBytes);
        EXPECT_EQ(
            co_await Net::async_write(*Client, Net::buffer(Burst.data(), Burst.size()), Net::use_awaitable),
            BurstBytes);
        co_await CheckBufferedReadBurst(*Plane, Burst);
        std::array<std::byte, 1> Next{};
        co_await CheckPlaneWrite(*Plane, *Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsAccess::AggregateCapacity(*DataPlane), Payload.size());
        Next[0] = std::byte{};
        const auto WaitingRead =
            co_await (Plane->ReadSome(Next) && CheckWriteWhileReadWaits(*Plane, *Client, *DataPlane));
        EXPECT_FALSE(WaitingRead.Failure.Failed());
        EXPECT_EQ(WaitingRead.Bytes, 1U);
        EXPECT_EQ(Next[0], std::byte{43});
        const auto ReadResult =
            co_await (Plane->ReadSome(Next) && CheckIdleAndSend(Executor, *Client, *DataPlane));
        EXPECT_FALSE(ReadResult.Failure.Failed());
        EXPECT_EQ(ReadResult.Bytes, 1U);
        EXPECT_EQ(Next[0], std::byte{42});
        EXPECT_EQ(Prism::Transport::Detail::TlsAccess::InputTailCapacity(*DataPlane), 0U);
        for (std::size_t Index = 0; Index < 4U; ++Index)
        {
            const auto Again =
                co_await (Plane->ReadSome(Next) && CheckIdleAndSend(Executor, *Client, *DataPlane));
            EXPECT_FALSE(Again.Failure.Failed());
            EXPECT_EQ(Again.Bytes, 1U);
            EXPECT_EQ(Next[0], std::byte{42});
            EXPECT_EQ(Prism::Transport::Detail::TlsAccess::InputTailCapacity(*DataPlane), 0U);
        }
        co_await CheckPartialStagedInput(*DataPlane, *Client, ServerLeaf->NativeSocket());
        std::vector<std::byte> Bulk(128U * 1024U);
        for (std::size_t Index = 0; Index < Bulk.size(); ++Index)
            Bulk[Index] = static_cast<std::byte>(Index % 251U);
        std::vector<std::byte> BulkReceived(Bulk.size());
        const auto [Sent, ReadCount] =
            co_await (Net::async_write(*Client, Net::buffer(Bulk), Net::use_awaitable) &&
                ReadComplete(*Plane, BulkReceived));
        EXPECT_EQ(Sent, Bulk.size());
        EXPECT_EQ(ReadCount, Bulk.size());
        EXPECT_EQ(BulkReceived, Bulk);
        co_await CheckPlaneWrite(*Plane, *Client, Bulk);
        co_await CheckPlaneWrite(*Plane, *Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsAccess::AggregateCapacity(*DataPlane), Payload.size());
        co_await CheckCancelAfterIdleWrite(*DataPlane, *Client);
        auto IdleState = Prism::Transport::Detail::TlsAccess::HoldIdleState(*DataPlane);
        EXPECT_TRUE(IdleState);
        const std::weak_ptr<void> IdleObserver = IdleState;
        EXPECT_TRUE(co_await Prism::Transport::Detail::TlsAccess::WaitReturned(*DataPlane));
        std::thread Destroyer([Plane = std::move(Plane)]() mutable { Plane.reset(); });
        Destroyer.join();
        Net::steady_timer AfterDestruction(Executor);
        AfterDestruction.expires_after(std::chrono::seconds(3));
        co_await AfterDestruction.async_wait(Net::use_awaitable);
        IdleState.reset();
        EXPECT_TRUE(IdleObserver.expired());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }
} // namespace

/** @brief 验证一次读取可消费多条已暂存 TLS 记录。 */
TEST(TlsDataPlaneStagedRead, ReadsBufferedRecordsInOneCall)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckStagedRecords(Executor),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证部分写入取消后对端收到的前缀不重复。 */
TEST(TlsDataPlaneStagedRead, CanceledPartialWriteContinuesWithoutDuplicateCiphertext)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckCanceledWrite(Executor),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证恢复冲刷不重复发送已交付前缀。 */
TEST(TlsDataPlaneStagedRead, ResumedFlushDoesNotResendDeliveredPrefix)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckResumedFlush(Executor),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证部分冲刷取消后仍可发送 TLS 关闭通知。 */
TEST(TlsDataPlaneStagedRead, PartialFlushCancellationThenCloseNotify)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckMockCanceledFlush(Executor, false),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证写入就绪与取消同时发生时仍报告取消。 */
TEST(TlsDataPlaneStagedRead, ReadyCompletionDoesNotOverrideCurrentCancellation)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckMockCanceledFlush(Executor, true),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}
