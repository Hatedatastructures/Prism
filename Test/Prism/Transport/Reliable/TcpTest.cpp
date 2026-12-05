/**
 * @file TcpTest.cpp
 * @brief 验证 TCP 收发、关闭及直接操作预约行为。
 */

#include <Prism/Transport/RelaySess.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/strand.hpp>

#include <chrono>
#include <exception>
#include <variant>

#include "../Core/Decorate.hpp"
#include <TestSupport/Fixtures/ByteText.hpp>
#include <TestSupport/Fixtures/Transport.hpp>

namespace
{
    using AcceptCompletion = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存 TCP 接受操作的服务端和完成结果。 */
    struct TcpAcceptState final
    {
        std::shared_ptr<Prism::Transport::Reliable> Server;
        std::exception_ptr Failure;
        std::shared_ptr<AcceptCompletion> Done;
    };

    /**
     * @brief 启动一次 TCP 接受并保存结果。
     * @param Acceptor 借用的监听器，须保持有效直至接受操作结束。
     * @return 共享的接受状态及完成通知。
     */
    auto StartTcpAccept(Net::ip::tcp::acceptor& Acceptor)
        -> std::shared_ptr<TcpAcceptState>
    {
        const auto State = std::make_shared<TcpAcceptState>();
        State->Done = std::make_shared<AcceptCompletion>(Acceptor.get_executor(), 1);
        Net::co_spawn(
            Acceptor.get_executor(),
            [&Acceptor, State]() -> Net::awaitable<void>
            {
                auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
                State->Server = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
            },
            [State](std::exception_ptr Error)
            {
                State->Failure = Error;
                (void)State->Done->try_send(boost::system::error_code{});
            });
        return State;
    }

    /**
     * @brief 等待接受操作结束并检查结果。
     * @param State 借用的状态句柄，须保持有效直至任务完成。
     * @return 接受成功且已创建服务端载体时为 true。
     */
    auto WaitTcpAccept(const std::shared_ptr<TcpAcceptState>& State)
        -> Net::awaitable<bool>
    {
        co_await State->Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Failure);
        co_return !State->Failure && State->Server != nullptr;
    }

    auto RunReliableLoopbackReadWrite(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Net::ip::tcp::acceptor Acceptor(IoContext, {Net::ip::tcp::v4(), 0});
        const auto Endpoint = Acceptor.local_endpoint();
        const auto ConnectEndpoint = Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Endpoint.port());
        auto ClientOwner = std::make_shared<Prism::Transport::Reliable>(IoContext.get_executor());
        auto& Client = *ClientOwner;
        boost::system::error_code OpenError;
        Client.NativeSocket().open(Net::ip::tcp::v4(), OpenError);
        if (OpenError)
        {
            EXPECT_TRUE(false) << "Open Failed: " << OpenError.message();
            const auto CloseReceipt46 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt46);
            co_return;
        }
        const auto Accept = StartTcpAccept(Acceptor);
        auto& Server = Accept->Server;
        co_await Client.NativeSocket().async_connect(ConnectEndpoint, Net::use_awaitable);
        if (!co_await WaitTcpAccept(Accept))
        {
            EXPECT_TRUE(false) << "Accept Failed";
            const auto CloseReceipt46 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt46);
            co_return;
        }
        Prism::Fault::Failure ErrorCode;
        const auto Written = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Client.WriteExact(SvBytes("hello")));
        EXPECT_EQ(Written, 5u);
        EXPECT_TRUE(ErrorCode.Succeeded());
        std::array<std::byte, 8> Buffer{};
        const auto ReadCount = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Server->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, 5u);
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(5))), "hello");
        const auto ReverseWritten = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Server->WriteExact(SvBytes("xyz")));
        EXPECT_EQ(ReverseWritten, 3u);
        const auto ReverseRead = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Client.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReverseRead, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(3))), "xyz");
        const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientOwner);
        const auto ServerReceipt = co_await Prism::Testing::CloseFixture(Server);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerReceipt);
    }

    auto RunReliableReadEof(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Net::ip::tcp::acceptor Acceptor(IoContext, {Net::ip::tcp::v4(), 0});
        const auto Endpoint = Acceptor.local_endpoint();
        const auto ConnectEndpoint = Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Endpoint.port());
        auto ClientOwner = std::make_shared<Prism::Transport::Reliable>(IoContext.get_executor());
        auto& Client = *ClientOwner;
        boost::system::error_code OpenError;
        Client.NativeSocket().open(Net::ip::tcp::v4(), OpenError);
        if (OpenError)
        {
            EXPECT_TRUE(false) << "Open Failed: " << OpenError.message();
            const auto CloseReceipt45 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt45);
            co_return;
        }
        const auto Accept = StartTcpAccept(Acceptor);
        auto& Server = Accept->Server;
        co_await Client.NativeSocket().async_connect(ConnectEndpoint, Net::use_awaitable);
        if (!co_await WaitTcpAccept(Accept))
        {
            EXPECT_TRUE(false) << "Accept Failed";
            const auto CloseReceipt45 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt45);
            co_return;
        }
        const auto ShutdownReceipt = co_await Client.WriteShutdown();
        EXPECT_TRUE(ShutdownReceipt.has_value());
        std::array<std::byte, 8> Buffer{};
        Prism::Fault::Failure ErrorCode;
        const auto ReadCount = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Server->ReadExact(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, 0u);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::Eof);
        const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientOwner);
        const auto ServerReceipt = co_await Prism::Testing::CloseFixture(Server);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerReceipt);
    }

    auto RunReliableBrokenPipe(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Net::ip::tcp::acceptor Acceptor(IoContext, {Net::ip::tcp::v4(), 0});
        const auto Endpoint = Acceptor.local_endpoint();
        const auto ConnectEndpoint = Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Endpoint.port());
        auto ClientOwner = std::make_shared<Prism::Transport::Reliable>(IoContext.get_executor());
        auto& Client = *ClientOwner;
        boost::system::error_code OpenError;
        Client.NativeSocket().open(Net::ip::tcp::v4(), OpenError);
        if (OpenError)
        {
            EXPECT_TRUE(false) << "Open Failed: " << OpenError.message();
            const auto CloseReceipt44 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt44);
            co_return;
        }
        const auto Accept = StartTcpAccept(Acceptor);
        auto& Server = Accept->Server;
        co_await Client.NativeSocket().async_connect(ConnectEndpoint, Net::use_awaitable);
        if (!co_await WaitTcpAccept(Accept))
        {
            EXPECT_TRUE(false) << "Accept Failed";
            const auto CloseReceipt44 = co_await Prism::Testing::CloseFixture(ClientOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt44);
            co_return;
        }
        const auto ShutdownReceipt = co_await Server->WriteShutdown();
        EXPECT_TRUE(ShutdownReceipt.has_value());
        const auto ServerClose = Server->Close();
        std::array<std::byte, 8> Buffer{};
        Prism::Fault::Failure ErrorCode;
        const auto ReadCount = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Client.ReadExact(std::span<std::byte>(Buffer)));
        EXPECT_TRUE(ReadCount == 0u || ErrorCode.Failed()) << "对端关闭后读应返回 EOF 或错误";
        bool Failed = false;
        Prism::Fault::Failure WriteError;
        for (int Attempt = 0; Attempt < 20 && !Failed; ++Attempt)
        {
            const auto Written = ([&](Prism::IoResult Result) { WriteError = Result.Failure; return Result.Bytes; })(co_await Client.WriteExact(SvBytes("Data")));
            if (WriteError.Failed() || Written == 0)
            {
                Failed = true;
            }
        }
        EXPECT_TRUE(Failed) << "对端关闭后写入应失败";
        const auto ServerDrain = co_await Server->Activity()->Drain();
        EXPECT_TRUE(ServerClose.has_value());
        EXPECT_TRUE(ServerDrain.has_value());
        const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientOwner);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
    }

    /** @brief 持有可靠传输测试的两个回环端点。 */
    struct ReliableLoopbackPair final
    {
        std::shared_ptr<Prism::Transport::Reliable> First;
        std::shared_ptr<Prism::Transport::Reliable> Second;
    };

    [[nodiscard]] auto MakeReliableLoopbackPair(Net::any_io_executor Executor)
        -> ReliableLoopbackPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::tcp::v4(), 0});
        const auto Endpoint =
            Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Acceptor.local_endpoint().port());
        Net::ip::tcp::socket Peer(Executor);
        boost::system::error_code Error;
        Peer.connect(Endpoint, Error);
        if (Error)
            throw boost::system::system_error(Error);
        auto Accepted = Acceptor.accept(Error);
        if (Error)
            throw boost::system::system_error(Error);
        return {std::make_shared<Prism::Transport::Reliable>(std::move(Accepted)),
                std::make_shared<Prism::Transport::Reliable>(std::move(Peer))};
    }

    auto CloseReliableLoopbackPair(ReliableLoopbackPair Pair)
        -> Net::awaitable<void>
    {
        const auto First = co_await Prism::Testing::CloseFixture(Pair.First);
        const auto Second = co_await Prism::Testing::CloseFixture(Pair.Second);
        Prism::Testing::ExpectFixtureCloseReceipt(First);
        Prism::Testing::ExpectFixtureCloseReceipt(Second);
    }

    auto RunReliableImmediateWriteRemainsAsynchronous(Net::strand<Net::any_io_executor> Strand)
        -> Net::awaitable<void>
    {
        auto Pair = MakeReliableLoopbackPair(Strand);
        auto Done = std::make_shared<AcceptCompletion>(Strand, 1);
        const std::array<std::byte, 8> Payload{};
        bool InitiationReturned{false};
        bool Completed{false};
        Prism::IoResult WriteResult;

        Pair.First->WriteSome(Payload,
                              [&, Done](Prism::IoResult Result)
                              {
                                  EXPECT_TRUE(InitiationReturned);
                                  WriteResult = Result;
                                  Completed = true;
                                  (void)Done->try_send(boost::system::error_code{});
                              });
        EXPECT_FALSE(Completed);
        InitiationReturned = true;

        co_await Done->async_receive(Net::use_awaitable);
        EXPECT_TRUE(Completed);
        EXPECT_TRUE(WriteResult.Failure.Succeeded());
        EXPECT_EQ(WriteResult.Bytes, Payload.size());

        std::array<std::byte, 8> Received{};
        const auto Read = co_await Pair.Second->ReadExact(Received);
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_EQ(Received, Payload);
        co_await CloseReliableLoopbackPair(Pair);
    }

    auto RunReliableImmediateReadRemainsAsynchronous(Net::strand<Net::any_io_executor> Strand)
        -> Net::awaitable<void>
    {
        auto Pair = MakeReliableLoopbackPair(Strand);
        const std::array<std::byte, 8> Payload{std::byte{0x10}, std::byte{0x11}, std::byte{0x12},
                                               std::byte{0x13}, std::byte{0x14}, std::byte{0x15},
                                               std::byte{0x16}, std::byte{0x17}};
        const auto Written = co_await Pair.Second->WriteExact(Payload);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Payload.size());

        auto Done = std::make_shared<AcceptCompletion>(Strand, 1);
        std::array<std::byte, 8> Received{};
        bool InitiationReturned{false};
        bool Completed{false};
        Prism::IoResult ReadResult;
        Pair.First->ReadSome(Received,
                             [&, Done](Prism::IoResult Result)
                             {
                                 EXPECT_TRUE(InitiationReturned);
                                 ReadResult = Result;
                                 Completed = true;
                                 (void)Done->try_send(boost::system::error_code{});
                             });
        EXPECT_FALSE(Completed);
        InitiationReturned = true;

        co_await Done->async_receive(Net::use_awaitable);
        EXPECT_TRUE(Completed);
        EXPECT_TRUE(ReadResult.Failure.Succeeded());
        EXPECT_EQ(ReadResult.Bytes, Payload.size());
        EXPECT_EQ(Received, Payload);
        co_await CloseReliableLoopbackPair(Pair);
    }

    template <typename A>
    auto RunCoroOnStrand(Net::io_context& IoContext, Net::strand<Net::any_io_executor> Strand, A Coro)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Failure;
        Net::co_spawn(Strand, std::move(Coro),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        IoContext.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunReliableDirectOperationRejectsRelayOpen(Net::strand<Net::any_io_executor> Strand)
        -> Net::awaitable<void>
    {
        auto Pair = MakeReliableLoopbackPair(Strand);
        auto Operation = Pair.First->AcquireDirectOperation();
        EXPECT_TRUE(Operation);
        if (!Operation)
        {
            co_await CloseReliableLoopbackPair(Pair);
            co_return;
        }

        std::exception_ptr Failure;
        try
        {
            Net::steady_timer Guard(Strand);
            Guard.expires_after(std::chrono::seconds(2));
            auto Race = co_await Net::experimental::awaitable_operators::operator||(
                Prism::Transport::RelaySess::Open(Pair.First, Strand), Guard.async_wait(Net::use_awaitable));
            Guard.cancel();
            EXPECT_EQ(Race.index(), 0U) << "RelaySess::Open did not reject an active direct token";
            if (Race.index() == 0U)
            {
                auto Session = std::move(std::get<0>(Race));
                EXPECT_FALSE(Session) << "RelaySess::Open accepted a direct token";
                EXPECT_TRUE(Pair.First->IsOpen());
                if (Session)
                {
                    (void)Session->Finish();
                    Session.reset();
                }
                Operation.reset();
                auto Reopened = co_await Prism::Transport::RelaySess::Open(Pair.First, Strand);
                EXPECT_TRUE(Reopened) << "RelaySess::Open failed after direct token release";
                if (Reopened)
                {
                    EXPECT_TRUE(Reopened->Finish());
                    Reopened.reset();
                }
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        Operation.reset();
        (void)Pair.First->Close();
        (void)co_await Pair.First->Activity()->Drain();
        co_await CloseReliableLoopbackPair(Pair);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunReliableDirectOperationBlocksColdSocketTransfer(Net::strand<Net::any_io_executor> Strand)
        -> Net::awaitable<void>
    {
        auto Pair = MakeReliableLoopbackPair(Strand);
        auto Operation = Pair.First->AcquireDirectOperation();
        EXPECT_TRUE(Operation);
        if (!Operation)
        {
            co_await CloseReliableLoopbackPair(Pair);
            co_return;
        }

        auto Transferred = Pair.First->ReleaseSocket();
        EXPECT_FALSE(Transferred.has_value())
            << "ReleaseSocket transferred the leaf during a direct operation";
        if (Transferred)
        {
            boost::system::error_code Error;
            Transferred->close(Error);
        }
        Operation.reset();
        co_await CloseReliableLoopbackPair(Pair);
    }
} // namespace

TEST(Reliable, LoopbackReadWriteFull)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunReliableLoopbackReadWrite(Ioc));
}

TEST(Reliable, ReadEofOnShutdown)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunReliableReadEof(Ioc));
}

TEST(Reliable, BrokenPipeOnPeerClose)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunReliableBrokenPipe(Ioc));
}

TEST(Reliable, DirectOperationRejectsRelayOpen)
{
    Net::io_context Ioc;
    const Net::strand<Net::any_io_executor> Strand(Ioc.get_executor());
    RunCoroOnStrand(Ioc, Strand, RunReliableDirectOperationRejectsRelayOpen(Strand));
}

TEST(Reliable, DirectOperationBlocksColdSocketTransfer)
{
    Net::io_context Ioc;
    const Net::strand<Net::any_io_executor> Strand(Ioc.get_executor());
    RunCoroOnStrand(Ioc, Strand, RunReliableDirectOperationBlocksColdSocketTransfer(Strand));
}

TEST(Reliable, ImmediateWriteRemainsAsynchronous)
{
    Net::io_context Ioc;
    const Net::strand<Net::any_io_executor> Strand(Ioc.get_executor());
    RunCoroOnStrand(Ioc, Strand, RunReliableImmediateWriteRemainsAsynchronous(Strand));
}

TEST(Reliable, ImmediateReadRemainsAsynchronous)
{
    Net::io_context Ioc;
    const Net::strand<Net::any_io_executor> Strand(Ioc.get_executor());
    RunCoroOnStrand(Ioc, Strand, RunReliableImmediateReadRemainsAsynchronous(Strand));
}

TEST(Reliable, ErrorInterruptReturnsPartial)
{
    // 组合操作：先读 3 字节，再遇错误 → 返回已读字节
    Net::io_context Loop;
    auto Mock = std::make_shared<ProgrammableMock>(Loop.get_executor());
    Mock->ReadFirstN_ = 3;
    Mock->ReadEc_ = std::make_error_code(std::errc::io_error);

    Prism::Fault::Failure OperationFailure;
    std::size_t ReceivedCount = 0;
    Net::co_spawn(
        Loop,
        [&]() -> Net::awaitable<void>
        {
            std::array<std::byte, 8> IoBuffer{};
            ReceivedCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await Mock->ReadExact(std::span<std::byte>(IoBuffer)));
        },
        Net::detached);
    Loop.run();
    EXPECT_EQ(ReceivedCount, 3u);
    EXPECT_TRUE(OperationFailure.Failed());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, Mock));
}

TEST(Reliable, WriteZeroMeansBrokenPipe)
{
    // 完整写收到零进度成功时明确返回 WouldBlock，不能猜测原生 broken_pipe。
    Net::io_context Loop;
    auto Mock = std::make_shared<ProgrammableMock>(Loop.get_executor());
    Mock->WriteN_ = 0;

    Prism::Fault::Failure OperationFailure;
    std::size_t ReceivedCount = 0;
    Net::co_spawn(
        Loop,
        [&]() -> Net::awaitable<void>
        {
            std::array<std::byte, 8> IoBuffer{};
            ReceivedCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await Mock->WriteExact(std::span<const std::byte>(IoBuffer)));
        },
        Net::detached);
    Loop.run();
    EXPECT_EQ(ReceivedCount, 0u);
    ASSERT_TRUE(OperationFailure.Failed());
    EXPECT_EQ(OperationFailure.Code, Prism::Fault::Code::WouldBlock);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, Mock));
}

TEST(Reliable, AccessorsAndRelease)
{
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<Prism::Transport::Reliable>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;

    EXPECT_EQ(TransportObject.TransportType(), Prism::IoCarrier::Type::Tcp);
    EXPECT_EQ(TransportObject.NextLayer(), nullptr);
    EXPECT_EQ(TransportObject.lowest_layer<Prism::Transport::Reliable>(), &TransportObject);
    EXPECT_NO_THROW((void)TransportObject.Executor());

    // 构造后 socket 未打开：Release 返回未打开的 socket
    auto Sock = TransportObject.ReleaseSocket();
    ASSERT_TRUE(Sock.has_value());
    EXPECT_FALSE(Sock->is_open());
    // 二次 Release：无 socket → nullopt
    EXPECT_FALSE(TransportObject.ReleaseSocket().has_value());

    auto SecondTransportOwner = std::make_shared<Prism::Transport::Reliable>(Loop.get_executor());
    auto& SecondTransport = *SecondTransportOwner;
    Prism::IoCarrier::ControlResult CloseResult;
    EXPECT_NO_THROW(CloseResult = SecondTransport.Close());
    EXPECT_TRUE(CloseResult.has_value());
    Prism::IoCarrier::ControlResult CancelResult;
    EXPECT_NO_THROW(CancelResult = SecondTransport.Cancel());
    EXPECT_TRUE(CancelResult.has_value());
    Loop.run();
    EXPECT_TRUE(Prism::Testing::DriveDrain(Loop, SecondTransportOwner).has_value());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}
