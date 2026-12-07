/**
 * @file Session.cpp
 * @brief VLESS 数据报和 UDP 隧道测试。
 */
#include <atomic>

#include "../Connection/SessHelp.hpp"

namespace
{
    /** @brief 首次关闭返回 WouldBlock，第二次才把关闭命令交给真实载体。 */
    class FailOnceOnCloseTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建首次关闭失败的测试载体。
         * @param Inner 共享持有的底层载体，不可为空。
         * @param Attempts 共享的关闭尝试计数。
         * @param RetryEntered 接收重试结果的通道。
         */
        FailOnceOnCloseTransmission(std::shared_ptr<MockTrans> Inner,
            std::shared_ptr<std::atomic<unsigned>> Attempts, std::shared_ptr<CompletionChannel> RetryEntered)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Attempts_(std::move(Attempts)),
              RetryEntered_(std::move(RetryEntered))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 获取测试载体的外部关闭回执。
         * @return 共享关闭回执。
         */
        [[nodiscard]] auto Receipt() const
            -> std::shared_ptr<Prism::Contract::TransportCloseAck>
        {
            return CloseReceipt();
        }

    protected:
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (Attempts_->fetch_add(1, std::memory_order_acq_rel) == 0U)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            const auto Closed = Inner_->Close();
            (void)RetryEntered_->try_send(boost::system::error_code{}, Closed.has_value());
            return Closed;
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        std::shared_ptr<MockTrans> Inner_;
        std::shared_ptr<std::atomic<unsigned>> Attempts_;
        std::shared_ptr<CompletionChannel> RetryEntered_;
    };

    /** @brief 保存数据报对端关闭用例的事件循环和内存流。 */
    struct VlessDgramPeerRequest final
    {
        Net::io_context& Io;
        std::shared_ptr<MemStream> Client;
        std::shared_ptr<MemStream> Server;
    };

    /** @brief 保存截断帧用例的输入和内存流。 */
    struct VlessTruncatedFrameRequest final
    {
        Net::io_context& Io;
        std::shared_ptr<MemStream> Client;
        std::shared_ptr<MemStream> Server;
        std::vector<std::uint8_t> Wire;
    };

    /** @brief 保存隧道关闭重试用例的资源和通知通道。 */
    struct VlessCloseRetryRequest final
    {
        std::shared_ptr<Vless::UdpTunnel> Tunnel;
        std::shared_ptr<FailOnceOnCloseTransmission> Carrier;
        std::shared_ptr<MockTrans> Inner;
        std::shared_ptr<Vless::Conn<>> Connection;
        std::shared_ptr<CompletionChannel> RetryEntered;
    };

    /** @brief 保存长度帧用例的读写两端。 */
    struct VlessLengthFrameRequest final
    {
        std::shared_ptr<MemStream> Server;
        std::shared_ptr<Vless::Dgram<>> Datagram;
    };

    /**
     * @brief 验证向已关闭对端发送数据报会失败。
     * @param Request 按值持有的测试两端；事件循环引用须保持有效。
     * @return 等待发送断言结束。
     */
    auto RunSendToClosedPeer(VlessDgramPeerRequest Request)
        -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Vless::Dgram<>>(Request.Client);
        (void)Request.Server->Close();
        const std::string Payload = "x";
        const auto Result = co_await Datagram->AsyncSendDatagram(AsU8(std::string_view(Payload)));
        EXPECT_TRUE(Result.Failure.Failed());
        (void)Datagram->Close();
    }

    /**
     * @brief 验证接收截断帧时返回报文错误。
     * @param Server 共享持有的读取端。
     * @return 等待接收断言结束。
     */
    auto RunTruncatedDatagramReader(std::shared_ptr<MemStream> Server)
        -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Vless::Dgram<>>(std::move(Server));
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::BadMessage);
        (void)Datagram->Close();
    }

    /**
     * @brief 写入截断帧并等待服务端读取断言。
     * @param Request 按值持有的测试两端和帧；事件循环引用须保持有效。
     * @return 等待服务端测试协程完成通知。
     */
    auto RunTruncatedDatagramFrame(VlessTruncatedFrameRequest Request)
        -> Net::awaitable<void>
    {
        auto Server = Request.Server;
        const auto ServerDone = SpawnServer(Request.Io.get_executor(), RunTruncatedDatagramReader(Server));
        const auto Write =
            co_await Request.Client->WriteSome(AsBytes(std::span<const std::uint8_t>(Request.Wire)));
        (void)Prism::Fault::ToNative(Write.Failure);
        (void)Request.Client->Close();
        const auto Completed = co_await ServerDone->async_receive(Net::use_awaitable);
        EXPECT_TRUE(Completed);
    }

    /**
     * @brief 验证对端关闭后的读取、取消及底层句柄操作。
     * @param Request 按值持有的测试两端；事件循环引用须保持有效。
     * @return 等待读写断言结束。
     */
    auto RunPeerClosedDatagram(VlessDgramPeerRequest Request)
        -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Vless::Dgram<>>(Request.Server);
        EXPECT_TRUE(Datagram->Executor());
        std::array<std::byte, 8> Buffer{};
        const auto Written = co_await Datagram->WriteSome(std::span<const std::byte>(Buffer.data(), 4));
        EXPECT_EQ(Written.Bytes, 4u);
        (void)Request.Client->Close();
        const auto Read = co_await Datagram->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0u);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Eof);
        (void)Datagram->Close();
        (void)Datagram->Cancel();
        EXPECT_NE(Datagram->NextLayer(), nullptr);
        const Vless::Dgram<>* ConstDatagram = Datagram.get();
        EXPECT_NE(ConstDatagram->NextLayer(), nullptr);
        EXPECT_TRUE(Datagram->Release());
    }

    /**
     * @brief 验证流承载的数据报长度帧。
     * @param Request 按值持有的写入端和数据报连接。
     * @return 等待读写断言结束。
     */
    auto RunLengthFramedDatagram(VlessLengthFrameRequest Request)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, 4> Wire{0, 2, 'o', 'k'};
        (void)co_await Request.Server->WriteExact(AsBytes(std::span<const std::uint8_t>(Wire)));
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Request.Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Payload, (std::vector<std::uint8_t>{'o', 'k'}));
        (void)Request.Datagram->Close();
        (void)Request.Server->Close();
    }

    /**
     * @brief 验证运行前取消的隧道保持取消结果。
     * @param Tunnel 共享持有的隧道。
     * @return 等待运行和排空断言结束。
     */
    auto RunUdpTunnelCancelBeforeRun(std::shared_ptr<Vless::UdpTunnel> Tunnel)
        -> Net::awaitable<void>
    {
        co_await Net::dispatch(Tunnel->Executor(), Net::use_awaitable);
        Tunnel->Cancel();
        const auto Run = co_await Tunnel->Run();
        EXPECT_FALSE(Run);
        if (!Run)
            EXPECT_EQ(Run.error().Code, Prism::Fault::Code::Canceled);
        const auto Drained = co_await Tunnel->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained)
            EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Tunnel->IsRetired());
    }

    /**
     * @brief 验证隧道拒绝底层报告超出缓冲的读取长度。
     * @param Tunnel 共享持有的隧道。
     * @return 等待运行和排空断言结束。
     */
    auto RunUdpTunnelRejectsOverreportedRead(std::shared_ptr<Vless::UdpTunnel> Tunnel)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Tunnel->Run();
        EXPECT_FALSE(Result);
        if (!Result)
            EXPECT_EQ(Result.error().Code, Prism::Fault::Code::InvalidArgument);
        const auto Drained = co_await Tunnel->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained)
            EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::InvalidArgument);
    }

    /**
     * @brief 验证首次关闭阻塞后重试并等待各层退休。
     * @param Request 按值持有的隧道、载体及重试通知。
     * @return 等待关闭回执和排空断言结束。
     */
    auto RunUdpTunnelWouldBlockCloseRetry(VlessCloseRetryRequest Request)
        -> Net::awaitable<void>
    {
        auto CarrierReceipt = Request.Carrier->Receipt();
        EXPECT_TRUE(CarrierReceipt);
        if (!CarrierReceipt)
            co_return;
        co_await Net::dispatch(Request.Tunnel->Executor(), Net::use_awaitable);
        Request.Tunnel->Close();
        EXPECT_TRUE(co_await Request.Tunnel->Run());

        const auto FirstDispatch = co_await Request.Carrier->AwaitCloseDispatch();
        EXPECT_FALSE(FirstDispatch);
        if (!FirstDispatch)
            EXPECT_EQ(FirstDispatch.error().Code, Prism::Fault::Code::WouldBlock);

        EXPECT_TRUE(Request.Carrier->Close());
        const auto Retried = co_await Request.RetryEntered->async_receive(Net::use_awaitable);
        EXPECT_TRUE(Retried);
        CarrierReceipt->ConfirmExternalClose();
        EXPECT_TRUE(co_await Request.Inner->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Request.Inner->Activity()->Drain());
        EXPECT_TRUE(Request.Inner->IsClosed());
        EXPECT_TRUE(co_await Request.Carrier->Activity()->Drain());
        EXPECT_TRUE(co_await Request.Tunnel->Drain());
        EXPECT_TRUE(Request.Carrier->Activity()->IsRetired());
        EXPECT_TRUE(Request.Connection->Activity()->IsRetired());
        EXPECT_TRUE(Request.Tunnel->IsRetired());
    }
} // namespace

TEST(VlessDgramSession, SendToClosedPeer)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());
    RunCoro(IoContext, RunSendToClosedPeer(VlessDgramPeerRequest{IoContext, ClientMemory, ServerMemory}));
}

TEST(VlessDgramSession, TruncatedLengthPrefixRejected)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());

    RunCoro(IoContext,
        RunTruncatedDatagramFrame(VlessTruncatedFrameRequest{IoContext, ClientMemory, ServerMemory, {0x00}}));
}

TEST(VlessDgramSession, DeclaredPayloadTruncationRejected)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());

    RunCoro(IoContext,
        RunTruncatedDatagramFrame(
            VlessTruncatedFrameRequest{IoContext, ClientMemory, ServerMemory, {0x00, 0x01}}));
}

TEST(VlessDgramSession, PeerClosedEof)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());

    RunCoro(IoContext, RunPeerClosedDatagram(VlessDgramPeerRequest{IoContext, ClientMemory, ServerMemory}));
}

TEST(VlessDgramSession, StreamBackedDatagramUsesLengthFrames)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());
    auto Datagram = std::make_shared<Vless::Dgram<>>(ClientMemory);
    RunCoro(IoContext, RunLengthFramedDatagram(VlessLengthFrameRequest{ServerMemory, std::move(Datagram)}));
}

TEST(VlessDgramSession, RejectsOverreportedStandardWrite)
{
    Net::io_context IoContext;
    auto Raw = std::make_shared<MockTrans>(IoContext.get_executor());
    Raw->OverreportWrite = true;
    auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
    const auto Payload = AsU8(std::string_view{"overreport"});

    auto TestCoroutine = [&]() -> Net::awaitable<void>
    {
        const auto Result = co_await Datagram->AsyncSendDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::InvalidArgument);
    };
    RunCoro(IoContext, std::move(TestCoroutine));
}

TEST(VlessDgramSession, RejectsOverreportedStandardRead)
{
    Net::io_context IoContext;
    auto Raw = std::make_shared<MockTrans>(IoContext.get_executor());
    Raw->OverreportRead = true;
    auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);

    auto TestCoroutine = [&]() -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::InvalidArgument);
    };
    RunCoro(IoContext, std::move(TestCoroutine));
}

TEST(VlessDgramSession, UdpTunnelRejectsStreamWithoutFrameBoundaries)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());
    auto Connection = std::make_shared<Vless::Conn<>>(ClientMemory, TestUuid());
    Vless::UdpTunnelOptions Options;
    Options.Target = MakeAddress(Vless::AddressType::Ipv4, "127.0.0.1", 53);
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(std::move(Connection), std::move(Options));
    auto TestCoroutine = [&]() -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, 3> IncompleteFrame{0, 3, 0x41};
        (void)co_await ServerMemory->WriteExact(AsBytes(std::span<const std::uint8_t>(IncompleteFrame)));
        (void)ServerMemory->Close();
        const auto Result = co_await Tunnel->Run();
        EXPECT_FALSE(Result);
        if (!Result)
            EXPECT_EQ(Result.error().Code, Prism::Fault::Code::BadMessage);
    };
    RunCoro(IoContext, std::move(TestCoroutine));
}

TEST(VlessDgramSession, UdpTunnelRejectsOverreportedRead)
{
    Net::io_context IoContext;
    auto Raw = std::make_shared<MockTrans>(IoContext.get_executor());
    Raw->TransportKind = Prism::IoTransport::Type::Udp;
    Raw->OverreportRead = true;
    auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
    Vless::UdpTunnelOptions Options;
    Options.Target = MakeAddress(Vless::AddressType::Ipv4, "127.0.0.1", 53);
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(std::move(Connection), std::move(Options));

    RunCoro(IoContext, RunUdpTunnelRejectsOverreportedRead(Tunnel));

    EXPECT_TRUE(Raw->IsClosed());
}

TEST(VlessDgramSession, UdpTunnelCloseBeforeRunCompletesNormally)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());
    (void)ServerMemory;
    auto Connection = std::make_shared<Vless::Conn<>>(ClientMemory, TestUuid());
    Vless::UdpTunnelOptions Options;
    Options.Target = MakeAddress(Vless::AddressType::Ipv4, "127.0.0.1", 53);
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(std::move(Connection), std::move(Options));

    auto TestCoroutine = [&]() -> Net::awaitable<void>
    {
        co_await Net::dispatch(Tunnel->Executor(), Net::use_awaitable);
        Tunnel->Close();
        const auto Run = co_await Tunnel->Run();
        EXPECT_TRUE(Run);
        const auto Drained = co_await Tunnel->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Tunnel->IsRetired());
    };
    RunCoro(IoContext, std::move(TestCoroutine));
}

TEST(VlessDgramSession, UdpTunnelCancelBeforeRunRemainsCanceled)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeSharedMemoryPair(IoContext.get_executor());
    (void)ServerMemory;
    auto Connection = std::make_shared<Vless::Conn<>>(ClientMemory, TestUuid());
    Vless::UdpTunnelOptions Options;
    Options.Target = MakeAddress(Vless::AddressType::Ipv4, "127.0.0.1", 53);
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(std::move(Connection), std::move(Options));

    RunCoro(IoContext, RunUdpTunnelCancelBeforeRun(Tunnel));
}

TEST(VlessDgramSession, UdpTunnelRetriesWouldBlockCloseAfterPhysicalRetirement)
{
    Net::io_context IoContext;
    auto Inner = std::make_shared<MockTrans>(IoContext.get_executor());
    auto Attempts = std::make_shared<std::atomic<unsigned>>(0U);
    auto RetryEntered = std::make_shared<CompletionChannel>(IoContext.get_executor(), 1);
    auto Raw = std::make_shared<FailOnceOnCloseTransmission>(Inner, Attempts, RetryEntered);
    auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
    Vless::UdpTunnelOptions Options;
    Options.Target = MakeAddress(Vless::AddressType::Ipv4, "127.0.0.1", 53);
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(Connection, std::move(Options));

    RunCoro(IoContext,
        RunUdpTunnelWouldBlockCloseRetry(
            VlessCloseRetryRequest{Tunnel, Raw, Inner, Connection, RetryEntered}));
    EXPECT_EQ(Attempts->load(std::memory_order_acquire), 2U);
    EXPECT_TRUE(Inner->IsClosed());
}
