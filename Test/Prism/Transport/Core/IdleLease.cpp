/** @file IdleLease.cpp @brief 挂起的通用中继读取对缓冲租约的所有权。 */
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <utility>

#include "SockProbe.hpp"

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;
    using StartChannel = Net::experimental::channel<void(boost::system::error_code, std::size_t)>;

    /**
     * @brief 建立一对本机 TCP 连接。
     * @param Executor 监听、连接和接收使用的执行器。
     * @return 等待连接建立，按客户端、服务端顺序交付两个 socket。
     */
    [[nodiscard]] auto ConnectedPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Net::ip::tcp::socket, 2>>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        auto Server = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
                                Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Net::ip::tcp::socket, 2>{std::move(Client), std::move(Server)};
    }

    /** @brief 首次读取时尝试通知方向，然后转发到 TCP 流。 */
    class ObservedReadStream final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 接管 socket 并借用读取开始通知通道。
         * @param Socket 移交给底层流的连接。
         * @param Started 借用的通知通道，须存活至读取任务结束。
         * @param Direction 发送到通道的方向标识。
         */
        ObservedReadStream(Net::ip::tcp::socket Socket, StartChannel& Started, std::size_t Direction)
            : Stream_(Prism::Transport::TcpStreamInput{.Socket = std::move(Socket)}), Started_(Started),
              Direction_(Direction)
        {
        }

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            if (!Reported_)
            {
                Reported_ = true;
                (void)Started_.try_send(boost::system::error_code{}, Direction_);
            }
            co_return co_await Stream_.ReadSome(Buffer);
        }

        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Stream_.WriteSome(Buffer);
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_return co_await Stream_.ShutdownWrite();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Stream_.Executor();
        }

    private:
        Prism::Transport::TcpStream Stream_;
        StartChannel& Started_;
        std::size_t Direction_;
        bool Reported_{false};
    };

    /**
     * @brief 检查空闲读取期间和中继取消后的缓冲租约。
     * @param Executor 驱动测试连接与中继的执行器。
     * @return 等待中继完成并检查租约与池用量。
     */
    auto VerifyIdleLease(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 2});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
        StartChannel Started(Executor, 2);
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        std::exception_ptr Error;
        Prism::Transport::RelayLaneResult Result;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<ObservedReadStream>(std::move(First[1]), Started, 0U),
            .Second = std::make_unique<ObservedReadStream>(std::move(Second[1]), Started, 1U),
            .Buffers = &Pool,
            .Lifetime = Lifetime};
        Net::co_spawn(
            Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            [&Done, &Error, &Result](std::exception_ptr Failure, Prism::Transport::RelayLaneResult Value)
            {
                Error = Failure;
                Result = std::move(Value);
                (void)Done.try_send(boost::system::error_code{});
            });
        const auto StartFirst = co_await Started.async_receive(Net::use_awaitable);
        const auto StartSecond = co_await Started.async_receive(Net::use_awaitable);
        EXPECT_NE(StartFirst, StartSecond);
        Net::steady_timer Idle(Executor);
        Idle.expires_after(std::chrono::seconds(3));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_EQ(Pool.ActiveLeases(), 2U);
        EXPECT_EQ(Pool.CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
        const std::array Payload{std::byte{0x47}, std::byte{0xa1}, std::byte{0x33}};
        std::array<std::byte, Payload.size()> Received{};
        EXPECT_EQ(co_await Net::async_write(First[0], Net::buffer(Payload), Net::use_awaitable),
                  Payload.size());
        EXPECT_EQ(co_await Net::async_read(Second[0], Net::buffer(Received), Net::use_awaitable),
                  Payload.size());
        EXPECT_EQ(Received, Payload);
        Lifetime->Cancel();
        co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
        EXPECT_EQ(Backing->CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
    }

    TEST(ByteStreamResource, IdleGenericReadsKeepLeasesUntilRetirement)
    {
        Net::io_context Context;
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Context, VerifyIdleLease(Context.get_executor()),
                      [&Error, &Done](std::exception_ptr Failure)
                      {
                          Error = Failure;
                          Done = true;
                      });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }
} // namespace
