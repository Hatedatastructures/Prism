/** @file CancelTest.cpp @brief 判别 awaitable 合取对内外取消的传播。 */
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <functional>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Tcp = Net::ip::tcp;

    constexpr auto WatchdogWindow = std::chrono::seconds{2};

    /** @brief 保存取消探针的通知、错误和读写结果。 */
    struct ProbeState final
    {
        explicit ProbeState(Net::any_io_executor Executor)
            : ReadStarted(Executor, 2), ReadDone(Executor, 2), WriteStarted(Executor, 8),
              WriteDone(Executor, 2)
        {
        }

        Signal ReadStarted;
        Signal ReadDone;
        Signal WriteStarted;
        Signal WriteDone;
        std::array<boost::system::error_code, 2> ReadError{};
        std::array<std::size_t, 2> ReadBytes{};
        boost::system::error_code WriteWaitError;
        Prism::Fault::Failure TcpReadFailure;
        Prism::Fault::Failure TcpWriteFailure;
        std::size_t TcpWriteCalls{0};
        std::size_t QueuedWriteBytes{0};
        bool TcpWriteFinished{false};
        std::exception_ptr Exception;
        bool TimedOut{false};
    };

    [[nodiscard]] auto ConnectedPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Tcp::socket, 2>>
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint{Net::ip::address_v4::loopback(), 0});
        Tcp::socket Client(Executor);
        auto Connected = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
                                   Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Tcp::socket, 2>{std::move(Client), std::move(Connected)};
    }

    [[nodiscard]] auto BackpressuredPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Tcp::socket, 2>>
    {
        Tcp::acceptor Acceptor(Executor);
        boost::system::error_code Error;
        Acceptor.open(Tcp::v4(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Acceptor.bind({Net::ip::address_v4::loopback(), 0}, Error);
        if (Error)
            throw boost::system::system_error(Error);
        Acceptor.set_option(Net::socket_base::send_buffer_size(1), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Acceptor.set_option(Net::socket_base::receive_buffer_size(1), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Acceptor.listen(Net::socket_base::max_listen_connections, Error);
        if (Error)
            throw boost::system::system_error(Error);
        Tcp::socket Client(Executor);
        Client.open(Tcp::v4(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Client.set_option(Net::socket_base::send_buffer_size(1), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Client.set_option(Net::socket_base::receive_buffer_size(1), Error);
        if (Error)
            throw boost::system::system_error(Error);
        auto Connected = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
                                   Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Tcp::socket, 2>{std::move(Client), std::move(Connected)};
    }

    auto AbortiveClose(Tcp::socket& Socket)
        -> void
    {
        boost::system::error_code Error;
        Socket.set_option(Net::socket_base::linger(true, 0), Error);
        EXPECT_FALSE(Error);
        Socket.close(Error);
        EXPECT_FALSE(Error);
    }

    template <typename... Socket>
    auto CloseSockets(boost::system::error_code& Error, Socket&... Sockets)
        -> void
    {
        (Sockets.close(Error), ...);
    }

    /**
     * @brief 发送开始信号，执行一次读取并记录完成结果。
     * @param Socket 借用的套接字。
     * @param State 借用的探针状态句柄。
     * @param Index 结果槽下标，须小于 2。
     * @return 执行读取探测的异步任务。
     * @note 套接字和状态句柄须保持有效直至任务完成；开始信号在发起读取前发送。
     */
    [[nodiscard]] auto PendingRead(Tcp::socket& Socket, const std::shared_ptr<ProbeState>& State,
                                   const std::size_t Index)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Buffer{};
        boost::system::error_code Error;
        (void)State->ReadStarted.try_send(boost::system::error_code{});
        State->ReadBytes[Index] = co_await Socket.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
        State->ReadError[Index] = Error;
        (void)State->ReadDone.try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto PendingReadWait(Tcp::socket& Socket, const std::shared_ptr<ProbeState>& State)
        -> Net::awaitable<void>
    {
        (void)State->ReadStarted.try_send(boost::system::error_code{});
        (void)co_await Socket.async_wait(Net::socket_base::wait_read,
                                         Net::redirect_error(Net::use_awaitable, State->ReadError[1]));
        (void)State->ReadDone.try_send(boost::system::error_code{});
    }

    /** @brief 表示测试中故意注入的对端分支异常。 */
    struct ProbeFailure final : std::runtime_error
    {
        ProbeFailure() : std::runtime_error("intentional peer branch failure")
        {
        }
    };

    /** @brief 携带写入失败原因的测试异常。 */
    struct ProbeWriteFailure final : std::runtime_error
    {
        explicit ProbeWriteFailure(const Prism::Fault::Failure Value)
            : std::runtime_error("intentional TCP write failure"), Value(Value)
        {
        }

        Prism::Fault::Failure Value;
    };

    [[nodiscard]] auto FailAfterReadsStarted(Net::any_io_executor Executor,
                                             const std::shared_ptr<ProbeState>& State,
                                             const std::size_t ReadCount)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < ReadCount; ++Index)
        {
            boost::system::error_code Error;
            (void)co_await State->ReadStarted.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        co_await Net::post(Executor, Net::use_awaitable);
        throw ProbeFailure{};
    }

    [[nodiscard]] auto WaitForWriteBlocked(Tcp::socket& Socket, const std::shared_ptr<ProbeState>& State)
        -> Net::awaitable<int>
    {
        (void)State->ReadStarted.try_send(boost::system::error_code{});
        (void)co_await Socket.async_wait(Net::socket_base::wait_write,
                                         Net::redirect_error(Net::use_awaitable, State->WriteWaitError));
        co_return 0;
    }

    [[nodiscard]] auto QueueUntilBlocked(Tcp::socket& Socket, std::size_t& QueuedBytes)
        -> bool
    {
        boost::system::error_code Error;
        Socket.non_blocking(true, Error);
        if (Error)
            return false;
        std::array<std::byte, 64U * 1024U> Payload{};
        for (std::size_t Index = 0U; Index < 1024U && !Error; ++Index)
        {
            const auto Written = Socket.write_some(Net::buffer(Payload), Error);
            QueuedBytes += Written;
            if (Error == Net::error::would_block || Error == Net::error::try_again)
                return true;
            if (Error || Written == 0U)
                return false;
        }
        return false;
    }

    [[nodiscard]] auto DirectTcpRead(Prism::Transport::TcpStream& Source,
                                     const std::shared_ptr<ProbeState>& State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1U> Buffer{};
        (void)State->ReadStarted.try_send(boost::system::error_code{});
        const auto Read = co_await Source.ReadSomeDirect(Buffer);
        State->ReadBytes[0] = Read.Bytes;
        State->TcpReadFailure = Read.Failure;
        (void)State->ReadDone.try_send(boost::system::error_code{});
    }

    /**
     * @brief 重复直接写入，直至出错、零进度或达到尝试次数上限。
     * @param Sink 借用的数据流。
     * @param State 借用的探针状态句柄。
     * @param Payload 借用的负载句柄，每次尝试都使用完整负载。
     * @return 执行写入探测的异步任务。
     * @note 流和两个句柄须保持有效直至任务完成。
     */
    [[nodiscard]] auto DirectTcpWrite(Prism::Transport::TcpStream& Sink,
                                      const std::shared_ptr<ProbeState>& State,
                                      const std::shared_ptr<const std::vector<std::byte>>& Payload)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < 256U; ++Index)
        {
            ++State->TcpWriteCalls;
            (void)State->WriteStarted.try_send(boost::system::error_code{});
            const auto Written = co_await Sink.WriteSomeDirect(*Payload);
            if (Written.Failure.Failed() || Written.Bytes == 0U)
            {
                State->TcpWriteFailure = Written.Failure;
                break;
            }
        }
        State->TcpWriteFinished = true;
        (void)State->WriteDone.try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto ThrowingDirectTcpWrite(Prism::Transport::TcpStream& Sink,
                                              const std::shared_ptr<ProbeState>& State,
                                              const std::shared_ptr<const std::vector<std::byte>>& Payload)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < 256U; ++Index)
        {
            ++State->TcpWriteCalls;
            (void)State->WriteStarted.try_send(boost::system::error_code{});
            const auto Written = co_await Sink.WriteSomeDirect(*Payload);
            if (Written.Failure.Failed() || Written.Bytes == 0U)
            {
                State->TcpWriteFailure = Written.Failure;
                State->TcpWriteFinished = true;
                (void)State->WriteDone.try_send(boost::system::error_code{});
                throw ProbeWriteFailure{Written.Failure};
            }
        }
        State->TcpWriteFailure = {Prism::Fault::Code::WouldBlock};
        State->TcpWriteFinished = true;
        (void)State->WriteDone.try_send(boost::system::error_code{});
        throw ProbeWriteFailure{State->TcpWriteFailure};
    }

    [[nodiscard]] auto RunPeerWriteFailureProbe()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto ReadPair = co_await ConnectedPair(Executor);
        auto WritePair = co_await BackpressuredPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        EXPECT_TRUE(QueueUntilBlocked(WritePair[0], State->QueuedWriteBytes))
            << "failed to establish TCP backpressure after " << State->QueuedWriteBytes << " bytes";
        if (State->QueuedWriteBytes == 0U)
            co_return;

        auto Source = std::make_shared<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(ReadPair[0])});
        auto Sink = std::make_shared<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(WritePair[0])});
        auto Payload = std::make_shared<const std::vector<std::byte>>(8U * 1024U * 1024U, std::byte{0x5A});
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&ReadPair, &WritePair, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                ReadPair[1].close(Ignored);
                WritePair[1].close(Ignored);
            });

        Net::co_spawn(
            Executor, [Source, Sink, State, Payload]() -> Net::awaitable<void>
            { co_await (DirectTcpRead(*Source, State) && ThrowingDirectTcpWrite(*Sink, State, Payload)); },
            [State, Done](std::exception_ptr Failure)
            {
                State->Exception = std::move(Failure);
                (void)Done->try_send(boost::system::error_code{});
            });

        for (std::size_t Index = 0U; Index < 2U; ++Index)
        {
            boost::system::error_code Error;
            if (Index == 0U)
                (void)co_await State->ReadStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            else
                (void)co_await State->WriteStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        EXPECT_FALSE(State->TcpWriteFinished);
        AbortiveClose(WritePair[1]);

        boost::system::error_code Error;
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        (void)Watchdog.cancel();
        EXPECT_FALSE(Error);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->Exception);
        EXPECT_TRUE(State->TcpWriteFailure.Failed());
        EXPECT_EQ(State->TcpReadFailure.Code, Prism::Fault::Code::Canceled);
    }

    [[nodiscard]] auto RunPeerWriteFailureWaitReadProbe()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto ReadPair = co_await ConnectedPair(Executor);
        auto WritePair = co_await BackpressuredPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        EXPECT_TRUE(QueueUntilBlocked(WritePair[0], State->QueuedWriteBytes))
            << "failed to establish TCP backpressure after " << State->QueuedWriteBytes << " bytes";
        if (State->QueuedWriteBytes == 0U)
            co_return;

        auto Sink = std::make_shared<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(WritePair[0])});
        auto Payload = std::make_shared<const std::vector<std::byte>>(8U * 1024U * 1024U, std::byte{0x5A});
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&ReadPair, &WritePair, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                ReadPair[0].close(Ignored);
                WritePair[1].close(Ignored);
            });

        Net::co_spawn(
            Executor,
            [&ReadPair, Sink, State, Payload]() -> Net::awaitable<void>
            {
                co_await (PendingReadWait(ReadPair[0], State) &&
                          ThrowingDirectTcpWrite(*Sink, State, Payload));
            },
            [State, Done](std::exception_ptr Failure)
            {
                State->Exception = std::move(Failure);
                (void)Done->try_send(boost::system::error_code{});
            });

        for (std::size_t Index = 0U; Index < 2U; ++Index)
        {
            boost::system::error_code Error;
            if (Index == 0U)
                (void)co_await State->ReadStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            else
                (void)co_await State->WriteStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        EXPECT_FALSE(State->TcpWriteFinished);
        AbortiveClose(WritePair[1]);

        boost::system::error_code Error;
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        (void)Watchdog.cancel();
        EXPECT_FALSE(Error);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->Exception);
        EXPECT_TRUE(State->TcpWriteFailure.Failed());
        EXPECT_EQ(State->ReadError[1], Net::error::operation_aborted);
    }

    [[nodiscard]] auto RunDirectTcpOverlapProbe()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto ReadPair = co_await ConnectedPair(Executor);
        auto WritePair = co_await BackpressuredPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        EXPECT_TRUE(QueueUntilBlocked(WritePair[0], State->QueuedWriteBytes))
            << "failed to establish TCP backpressure after " << State->QueuedWriteBytes << " bytes";
        if (State->QueuedWriteBytes == 0U)
            co_return;

        auto Source = std::make_shared<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(ReadPair[0])});
        auto Sink = std::make_shared<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(WritePair[0])});
        auto Payload = std::make_shared<const std::vector<std::byte>>(8U * 1024U * 1024U, std::byte{0x5A});
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&ReadPair, &WritePair, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                ReadPair[1].close(Ignored);
                WritePair[1].close(Ignored);
            });

        Net::co_spawn(
            Executor,
            [Source, Sink, State, Payload]() -> Net::awaitable<void>
            {
                co_await Net::this_coro::reset_cancellation_state(Net::enable_total_cancellation());
                co_await (DirectTcpRead(*Source, State) && DirectTcpWrite(*Sink, State, Payload));
            },
            Net::bind_cancellation_slot(Lifetime->Slot(Prism::Transport::ConnLife::Direction::First),
                                        [State, Done](std::exception_ptr Failure)
                                        {
                                            State->Exception = std::move(Failure);
                                            (void)Done->try_send(boost::system::error_code{});
                                        }));

        for (std::size_t Index = 0U; Index < 2U; ++Index)
        {
            boost::system::error_code Error;
            if (Index == 0U)
                (void)co_await State->ReadStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            else
                (void)co_await State->WriteStarted.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        EXPECT_FALSE(State->TcpWriteFinished);
        Lifetime->Cancel();

        boost::system::error_code Error;
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        (void)Watchdog.cancel();
        EXPECT_FALSE(Error);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Exception);
        EXPECT_GT(State->TcpWriteCalls, 0U);
        EXPECT_EQ(State->TcpReadFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->TcpWriteFailure.Code, Prism::Fault::Code::Canceled);
    }

    [[nodiscard]] auto RunPeerFailureProbe()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = co_await ConnectedPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&Pair, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                Pair[0].close(Ignored);
                Pair[1].close(Ignored);
            });
        try
        {
            co_await (PendingRead(Pair[0], State, 0U) && FailAfterReadsStarted(Executor, State, 1U));
        }
        catch (...)
        {
            State->Exception = std::current_exception();
        }
        (void)Watchdog.cancel();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->Exception);
        EXPECT_EQ(State->ReadBytes[0], 0U);
        EXPECT_EQ(State->ReadError[0], Net::error::operation_aborted);
    }

    [[nodiscard]] auto RunParentCancellationProbe(Net::cancellation_slot Slot, std::function<void()> Cancel)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&First, &Second, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                CloseSockets(Ignored, First[0], First[1], Second[0], Second[1]);
            });
        Net::co_spawn(
            Executor, [&First, &Second, State]() -> Net::awaitable<void>
            { co_await (PendingRead(First[0], State, 0U) && PendingRead(Second[0], State, 1U)); },
            Net::bind_cancellation_slot(Slot,
                                        [State, Done](std::exception_ptr Error)
                                        {
                                            State->Exception = std::move(Error);
                                            (void)Done->try_send(boost::system::error_code{});
                                        }));
        for (std::size_t Index = 0U; Index < 2U; ++Index)
        {
            boost::system::error_code Error;
            (void)co_await State->ReadStarted.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        Cancel();
        boost::system::error_code Error;
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        (void)Watchdog.cancel();
        EXPECT_FALSE(Error);
        EXPECT_FALSE(State->TimedOut);
        for (const auto& ReadError : State->ReadError)
            EXPECT_EQ(ReadError, Net::error::operation_aborted);
    }

    [[nodiscard]] auto RunConnectionLifetimeWriteWaitProbe()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto ReadPair = co_await ConnectedPair(Executor);
        auto WritePair = co_await BackpressuredPair(Executor);
        auto State = std::make_shared<ProbeState>(Executor);
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1);
        Net::steady_timer Watchdog(Executor, WatchdogWindow);
        Watchdog.async_wait(
            [&ReadPair, &WritePair, State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                boost::system::error_code Ignored;
                CloseSockets(Ignored, ReadPair[0], ReadPair[1], WritePair[0], WritePair[1]);
            });

        boost::system::error_code Error;
        WritePair[0].non_blocking(true, Error);
        EXPECT_FALSE(Error);
        std::array<std::byte, 64U * 1024U> Payload{};
        for (std::size_t Index = 0U; Index < 512U && !Error; ++Index)
        {
            const auto Written = WritePair[0].write_some(Net::buffer(Payload), Error);
            State->QueuedWriteBytes += Written;
            if (Written == 0U && !Error)
            {
                ADD_FAILURE() << "non-blocking write made no progress";
                break;
            }
            if (Error == Net::error::would_block || Error == Net::error::try_again)
                break;
        }
        const bool IsBlocked = Error == Net::error::would_block || Error == Net::error::try_again;
        EXPECT_TRUE(IsBlocked) << "failed to establish a real pending write wait after "
                               << State->QueuedWriteBytes << " queued bytes";
        if (!IsBlocked)
            co_return;
        Error.clear();

        Net::co_spawn(
            Executor, [&ReadPair, &WritePair, State]() -> Net::awaitable<void>
            { co_await (PendingRead(ReadPair[0], State, 0U) && WaitForWriteBlocked(WritePair[0], State)); },
            Net::bind_cancellation_slot(Lifetime->Slot(Prism::Transport::ConnLife::Direction::First),
                                        [State, Done](std::exception_ptr Failure)
                                        {
                                            State->Exception = std::move(Failure);
                                            (void)Done->try_send(boost::system::error_code{});
                                        }));
        for (std::size_t Index = 0U; Index < 2U; ++Index)
        {
            Error.clear();
            (void)co_await State->ReadStarted.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
        }
        Lifetime->Cancel();
        Error.clear();
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        (void)Watchdog.cancel();
        EXPECT_FALSE(Error);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_EQ(State->ReadError[0], Net::error::operation_aborted);
        EXPECT_EQ(State->WriteWaitError, Net::error::operation_aborted);
    }

    TEST(ConnectionCancellation, PeerFailureCancelsPendingRead)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunPeerFailureProbe(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, ParentCancellationReachesBothPendingReads)
    {
        Net::io_context Io;
        Net::cancellation_signal Cancellation;
        std::exception_ptr Failure;
        Net::co_spawn(Io,
                      RunParentCancellationProbe(Cancellation.slot(), [&Cancellation]
                                                 { Cancellation.emit(Net::cancellation_type::all); }),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, ConnectionLifetimeCancelReachesBothPendingReads)
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
        std::exception_ptr Failure;
        Net::co_spawn(Executor,
                      RunParentCancellationProbe(Lifetime->Slot(Prism::Transport::ConnLife::Direction::First),
                                                 [Lifetime] { Lifetime->Cancel(); }),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, ConnectionLifetimeCancelReachesPendingWriteWait)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunConnectionLifetimeWriteWaitProbe(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, ConnectionLifetimeCancelReachesDirectTcpReadAndWrite)
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        std::exception_ptr Failure;
        Net::co_spawn(Executor, RunDirectTcpOverlapProbe(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, PeerWriteFailureCancelsPendingDirectTcpRead)
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        std::exception_ptr Failure;
        Net::co_spawn(Executor, RunPeerWriteFailureProbe(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(ConnectionCancellation, PeerWriteFailureCancelsPendingTcpReadWait)
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        std::exception_ptr Failure;
        Net::co_spawn(Executor, RunPeerWriteFailureWaitReadProbe(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

} // namespace
