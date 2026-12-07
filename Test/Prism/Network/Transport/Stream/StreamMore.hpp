/** @file StreamMore.hpp @brief 字节流排空、慢客户端与公平性测试场景。 */
#pragma once
#include "StreamFix.hpp"

namespace
{

    /**
     * @brief 持有 I/O 预约直到单字节读取结束。
     * @param Stream 须在读取结束前保持有效的字节流。
     * @param Guard 按值持有的生命周期预约。
     * @return 交付读取结果的异步操作。
     */
    [[nodiscard]] auto GuardedRead(Prism::Transport::TcpStream& Stream,
        Prism::Transport::ConnLifetime::IoGuard Guard)
        -> Net::awaitable<Prism::IoResult>
    {
        std::array<std::byte, 1> Buffer{};
        (void)Guard;
        co_return co_await Stream.ReadSome(Buffer);
    }

    /**
     * @brief 检查挂起读取取消及排空唤醒。
     * @param Executor 用于创建 socket 和执行 I/O 的执行器。
     * @param RegisterAfterCompletion 是否在读取完成后才等待排空。
     * @param FailCancellation 是否注入另一个方向的取消异常。
     * @return 完成排空和取消结果检查的异步操作。
     */
    [[nodiscard]] auto DrainScenario(Net::any_io_executor Executor, const bool RegisterAfterCompletion,
        const bool FailCancellation = false)
        -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Stream = MakeStream(std::move(Pair[1]));
        Prism::Transport::ConnLifetime Lifetime(Executor);
        auto Directions = Lifetime.AcquireDirections();
        EXPECT_TRUE(Directions);
        if (!Directions)
            co_return;
        auto Guard = Directions->TakeFirst();
        auto Unused = Directions->TakeSecond();
        Unused.reset();
        EXPECT_TRUE(Guard);
        if (!Guard)
            co_return;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        Prism::IoResult Read;
        std::exception_ptr Exception;
        bool CallbackReturned = false;
        Net::co_spawn(Executor, GuardedRead(*Stream, std::move(*Guard)),
            Net::bind_cancellation_slot(Lifetime.Slot(Prism::Transport::ConnLifetime::Direction::First),
                [&Done, &Read, &Exception, &CallbackReturned](std::exception_ptr Error, Prism::IoResult Value)
                {
                    Exception = std::move(Error);
                    Read = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                    CallbackReturned = true;
                }));
        co_await Net::post(Executor, Net::use_awaitable);
        if (FailCancellation)
            Lifetime.Slot(Prism::Transport::ConnLifetime::Direction::Second)
                .assign([](Net::cancellation_type) { throw std::bad_alloc{}; });
        const auto Waiting = Lifetime.BeginDrain();
        EXPECT_TRUE(Waiting);
        EXPECT_TRUE(Waiting && *Waiting);
        if (!Waiting)
        {
            co_await Done.async_receive(Net::use_awaitable);
            co_return;
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        if (RegisterAfterCompletion)
            co_await Done.async_receive(Net::use_awaitable);
        if (*Waiting)
            co_await Lifetime.WaitForIdle();
        EXPECT_TRUE(CallbackReturned);
        if (!RegisterAfterCompletion)
            co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Exception);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        Prism::Fault::Code ExpectedCode;
        if (FailCancellation)
        {
            ExpectedCode = Prism::Fault::Code::ResourceUnavailable;
        }
        else
        {
            ExpectedCode = Prism::Fault::Code::Success;
        }
        EXPECT_EQ(Lifetime.CancellationFailure().Code, ExpectedCode);
    }

    /**
     * @brief 向 socket 写入载荷并保留原生错误。
     * @param Socket 须在操作结束前保持有效的 socket。
     * @param Data 须在操作结束前保持有效的载荷。
     * @return 交付字节数和错误的异步操作。
     */
    [[nodiscard]] auto SlowClientWrite(Net::ip::tcp::socket& Socket, const std::vector<std::byte>& Data)
        -> Net::awaitable<Prism::IoResult>
    {
        boost::system::error_code Error;
        const auto Bytes = co_await Net::async_write(Socket, Net::buffer(Data),
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    /**
     * @brief 检查慢客户端阻塞后的取消和缓冲上限。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成慢客户端取消场景的异步操作。
     */
    [[nodiscard]] auto SlowClientScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        boost::system::error_code Error;
        Second[1].set_option(Net::socket_base::send_buffer_size(4096), Error);
        EXPECT_FALSE(Error);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 2});
        Prism::Transport::BufferPool Pool(Backing);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor)};
        std::vector<std::byte> Payload(16U * 1024U * 1024U, std::byte{0x5a});
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 2);
        Net::cancellation_signal Cancellation;
        Prism::Transport::RelayLaneResult Result;
        Prism::IoResult Write;
        std::exception_ptr RelayException;
        std::exception_ptr WriteException;
        bool WriterDone = false;
        bool WasBlocked = false;
        Net::co_spawn(Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Result, &RelayException](std::exception_ptr Exception,
                    Prism::Transport::RelayLaneResult Value)
                {
                    RelayException = std::move(Exception);
                    Result = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        Net::co_spawn(Executor, SlowClientWrite(First[0], Payload),
            [&Done, &Write, &WriteException, &WriterDone](std::exception_ptr Exception, Prism::IoResult Value)
            {
                WriteException = std::move(Exception);
                Write = std::move(Value);
                WriterDone = true;
                (void)Done.try_send(boost::system::error_code{});
            });
        Net::steady_timer Stall(Executor);
        Stall.expires_after(std::chrono::milliseconds(100));
        Stall.async_wait(
            [&](const boost::system::error_code& TimerError)
            {
                if (TimerError)
                    return;
                WasBlocked = !WriterDone && Pool.ActiveLeases() == 2U;
                EXPECT_LE(Pool.CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
                Cancellation.emit(Net::cancellation_type::all);
                boost::system::error_code Ignored;
                First[0].cancel(Ignored);
            });
        co_await Done.async_receive(Net::use_awaitable);
        co_await Done.async_receive(Net::use_awaitable);
        (void)Stall.cancel();
        EXPECT_TRUE(WasBlocked);
        EXPECT_FALSE(RelayException);
        EXPECT_FALSE(WriteException);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_LT(Write.Bytes, Payload.size());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
    }

    /**
     * @brief 检查连续立即完成的读写会让出执行权。
     * @param Executor 用于创建 socket 和执行 I/O 的执行器。
     * @return 完成两个方向公平性检查的异步操作。
     */
    [[nodiscard]] auto ImmediateIoFairnessScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        constexpr std::size_t Iterations = 64;
        auto Pair = co_await ConnectedPair(Executor);
        std::array<std::byte, Iterations> Payload{}, Read{}, Received{};
        Payload.fill(std::byte{42});
        co_await Net::async_write(Pair[0], Net::buffer(Payload), Net::use_awaitable);
        co_await Pair[1].async_wait(Net::ip::tcp::socket::wait_read, Net::use_awaitable);
        auto Stream = MakeStream(std::move(Pair[1]));
        for (const bool Reading : {true, false})
        {
            auto Yielded = std::make_shared<bool>(false);
            Net::post(Executor, [Yielded] { *Yielded = true; });
            std::size_t BeforeYield = 0;
            for (std::size_t Index = 0; Index < Iterations; ++Index)
            {
                Prism::IoResult Result;
                if (Reading)
                {
                    Result = co_await Stream->ReadSome(std::span(Read).subspan(Index, 1));
                }
                else
                {
                    Result =
                        co_await Stream->WriteSome(std::span<const std::byte>(Payload).subspan(Index, 1));
                }
                const bool Succeeded = Result.Failure.Succeeded() && Result.Bytes == 1U;
                EXPECT_TRUE(Succeeded);
                if (!Succeeded)
                {
                    co_return;
                }
                if (!*Yielded)
                {
                    ++BeforeYield;
                }
            }
            EXPECT_GT(BeforeYield, 0U);
            EXPECT_LT(BeforeYield, Iterations);
        }
        co_await Net::async_read(Pair[0], Net::buffer(Received), Net::use_awaitable);
        EXPECT_TRUE(Read == Payload && Received == Payload);
    }

    /**
     * @brief 运行带五秒取消期限的异步测试场景。
     * @param Io 用于驱动场景和期限定时器的事件循环。
     * @param Scenario 按值移交的待运行场景。
     */
    auto RunScenario(Net::io_context& Io, Net::awaitable<void> Scenario)
        -> void
    {
        Net::cancellation_signal Cancellation;
        Net::steady_timer Deadline(Io);
        std::exception_ptr Error;
        bool TimedOut = false;
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&Cancellation, &TimedOut](const boost::system::error_code& Value)
            {
                if (Value)
                    return;
                TimedOut = true;
                Cancellation.emit(Net::cancellation_type::all);
            });
        Net::co_spawn(Io, std::move(Scenario),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Deadline, &Error](std::exception_ptr Value)
                {
                    Error = std::move(Value);
                    (void)Deadline.cancel();
                }));
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Error);
    }

} // namespace
