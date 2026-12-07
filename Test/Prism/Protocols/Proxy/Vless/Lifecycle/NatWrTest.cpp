/** @file NatWrTest.cpp @brief 真实 TCP 背压下的 XUDP writer。 */
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Xudp = Prism::Vless::Xudp;
    using Tcp = Net::ip::tcp;

    /** @brief 持有真实 TCP 背压场景的连接、写入器和观测结果。 */
    struct NativeWriterFixture final
    {
        /**
         * @brief 创建监听器、对端 socket 和同步组件。
         * @param Executor 驱动测试网络操作的执行器。
         */
        explicit NativeWriterFixture(Net::any_io_executor Executor)
            : Acceptor(Executor, {Net::ip::address_v4::loopback(), 0}), Peer(Executor), Deadline(Executor),
              Done(Executor, 2)
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket Peer;
        Net::steady_timer Deadline;
        Net::experimental::channel<void(boost::system::error_code, unsigned)> Done;
        std::shared_ptr<Prism::Transport::Reliable> Carrier;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::shared_ptr<Xudp::Writer> Writer;
        std::unique_ptr<Prism::Transport::RelaySession> Session;
        std::array<Xudp::WriteResult, 2> Results{};
        std::exception_ptr Failure;
        std::size_t Filled{0};
        bool Blocked{false};
        bool Pending{false};
        bool TimedOut{false};
    };

    /**
     * @brief 提交一条带序号的测试载荷并通知完成。
     * @param State 共享持有的测试状态。
     * @param Index 结果槽和载荷使用的序号，须为 0 或 1。
     * @return 等待写入结果并通知测试。
     */
    auto Send(std::shared_ptr<NativeWriterFixture> State, unsigned Index)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Wire(65536U, std::byte{static_cast<unsigned char>(Index + 1U)});
        State->Results[Index] = co_await State->Writer->Send({std::move(Wire), 65536U});
        (void)State->Done.try_send(boost::system::error_code{}, Index);
    }

    /**
     * @brief 制造 TCP 背压并验证排队数据的顺序和排空。
     * @param State 共享持有的测试状态。
     * @return 等待网络操作、写入任务及载体收尾结束。
     */
    auto Exercise(std::shared_ptr<NativeWriterFixture> State)
        -> Net::awaitable<void>
    {
        co_await State->Peer.async_connect(State->Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State->Acceptor.async_accept(Net::use_awaitable);
        Socket.set_option(Net::socket_base::send_buffer_size(4096));
        State->Peer.set_option(Net::socket_base::receive_buffer_size(4096));
        State->Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const auto Executor = State->Carrier->Executor();
        State->Session = co_await Prism::Transport::RelaySession::Open(State->Carrier, Executor);
        if (!State->Session)
            co_return;
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor);
        State->Writer = std::make_shared<Xudp::Writer>(State->Carrier, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        State->Writer->BindBorrowed(State->Session.get());

        const std::array<std::byte, 4096> Fill{};
        for (std::size_t Index = 0; Index < 2048U; ++Index)
        {
            const auto Result = State->Session->TryWrite(Fill);
            if (!Result)
            {
                State->Blocked = true;
                break;
            }
            if (Result->Failure.Failed() || Result->Bytes == 0U)
                break;
            State->Filled += Result->Bytes;
        }
        if (State->Blocked)
        {
            const auto Complete = [State](std::exception_ptr Error)
            {
                if (Error)
                {
                    State->Failure = Error;
                    State->Writer->Close();
                }
            };
            Net::co_spawn(Executor, Send(State, 0U), Complete);
            co_await Net::post(Executor, Net::use_awaitable);
            Net::co_spawn(Executor, Send(State, 1U), Complete);
            co_await Net::post(Executor, Net::use_awaitable);
            State->Pending = State->Writer->DirectActivity()->Active() == 1U && !State->Done.ready();
            std::vector<std::byte> Received(State->Filled + 2U * 65536U);
            co_await Net::async_read(State->Peer, Net::buffer(Received), Net::use_awaitable);
            EXPECT_TRUE(std::all_of(Received.begin(), Received.begin() + State->Filled,
                [](std::byte Value) { return Value == std::byte{0}; }));
            EXPECT_TRUE(
                std::all_of(Received.begin() + State->Filled, Received.begin() + State->Filled + 65536U,
                    [](std::byte Value) { return Value == std::byte{1}; }));
            EXPECT_TRUE(std::all_of(Received.begin() + State->Filled + 65536U, Received.end(),
                [](std::byte Value) { return Value == std::byte{2}; }));
            (void)co_await State->Done.async_receive(Net::use_awaitable);
            (void)co_await State->Done.async_receive(Net::use_awaitable);
        }
        State->Writer->Seal();
        EXPECT_TRUE(co_await State->Writer->DirectActivity()->Drain());
        EXPECT_TRUE(co_await State->Tasks->Drain());
        State->Writer->Close();
        EXPECT_TRUE(co_await State->Carrier->AwaitCloseDispatch());
        EXPECT_TRUE(State->Session->Finish());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
        boost::system::error_code Error;
        State->Peer.close(Error);
        State->Deadline.cancel();
    }
} // namespace

TEST(XudpNativeWriter, FullSocketPreservesQueuedRepliesAndDrains)
{
    Net::io_context Io;
    auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<NativeWriterFixture>(Executor);
    State->Deadline.expires_after(std::chrono::seconds(5));
    State->Deadline.async_wait(
        [State](boost::system::error_code Error)
        {
            if (Error)
                return;
            State->TimedOut = true;
            if (State->Writer)
                State->Writer->Close();
            boost::system::error_code Ignored;
            State->Peer.close(Ignored);
        });
    Net::co_spawn(Executor, Exercise(State),
        [State](std::exception_ptr Error)
        {
            if (Error)
                State->Failure = Error;
        });
    Io.run();
    ASSERT_FALSE(State->Failure);
    EXPECT_FALSE(State->TimedOut);
    EXPECT_GT(State->Filled, 0U);
    EXPECT_TRUE(State->Blocked);
    EXPECT_TRUE(State->Pending);
    EXPECT_TRUE(State->Results[0].Succeeded());
    EXPECT_TRUE(State->Results[1].Succeeded());
}
