/** @file WriteAbort.cpp @brief 真实 socket 短写之间的取消与进度。 */
#include "CancelSock.hpp"

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    enum class ExactWriteMode
    {
        Complete,
        Canceled,
        CanceledWithFailure
    };

    /**
     * @brief 核对取消或对照场景中的已交付字节和半关闭。
     * @param State 借用的场景状态。
     * @param Mode 选择完整写入、取消或取消并注入故障。
     * @return 执行场景检查的异步任务。
     * @note State 须在任务及其相关回调结束前保持有效。
     */
    auto RunExactWrite(ExactWriteScenario& State, const ExactWriteMode Mode)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        const std::array Wire{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'}, std::byte{'E'},
                              std::byte{'F'}, std::byte{'G'}, std::byte{'H'}, std::byte{'I'}, std::byte{'J'},
                              std::byte{'K'}, std::byte{'L'}, std::byte{'M'}};

        Outer->WriteExact(Wire,
                          Net::bind_cancellation_slot(
                              State.Cancellation.slot(),
                              [&State](Prism::IoResult Result)
                              {
                                  State.Result = std::move(Result);
                                  ++State.Calls;
                                  Net::post(State.Peer.get_executor(), [&State]
                                            { (void)State.Completed.try_send(boost::system::error_code{}); });
                              }));
        co_await Outer->WaitReady();
        std::array<std::byte, 6> Prefix{};
        EXPECT_EQ(co_await Net::async_read(State.Peer, Net::buffer(Prefix), Net::use_awaitable),
                  Prefix.size());
        EXPECT_TRUE(std::equal(Prefix.begin(), Prefix.end(), Wire.begin()));
        const bool Cancel = Mode != ExactWriteMode::Complete;
        const bool InjectFailure = Mode == ExactWriteMode::CanceledWithFailure;
        const auto NativeFailure = std::make_error_code(std::errc::connection_reset);
        if (Cancel)
        {
            Outer->MarkCanceled();
            State.Cancellation.emit(Net::cancellation_type::partial);
        }
        if (InjectFailure)
            Outer->SetHeldFailure({Prism::Fault::Code::Timeout, NativeFailure});
        Outer->ReleaseHeld();
        co_await State.Completed.async_receive(Net::use_awaitable);
        EXPECT_EQ(State.Calls, 1U);
        std::size_t ExpectedBytes;
        if (Cancel)
        {
            ExpectedBytes = Prefix.size();
        }
        else
        {
            ExpectedBytes = Wire.size();
        }
        EXPECT_EQ(State.Result.Bytes, ExpectedBytes);
        Prism::Fault::Code ExpectedCode;
        if (InjectFailure)
        {
            ExpectedCode = Prism::Fault::Code::Timeout;
        }
        else if (Cancel)
        {
            ExpectedCode = Prism::Fault::Code::Canceled;
        }
        else
        {
            ExpectedCode = Prism::Fault::Code::Success;
        }
        EXPECT_EQ(State.Result.Failure.Code, ExpectedCode);
        const auto NativeSuccess = static_cast<std::error_code>(boost::system::error_code{});
        std::error_code ExpectedNative;
        if (InjectFailure)
        {
            ExpectedNative = NativeFailure;
        }
        else if (Cancel)
        {
            ExpectedNative = std::error_code{};
        }
        else
        {
            ExpectedNative = NativeSuccess;
        }
        EXPECT_EQ(State.Result.Failure.Native, ExpectedNative);
        EXPECT_EQ(Outer->StartsAfterCancel(), 0U);

        EXPECT_TRUE(co_await Outer->WriteShutdown());
        std::array<std::byte, Wire.size()> Tail{};
        boost::system::error_code Error;
        const auto TailBytes = co_await Net::async_read(State.Peer, Net::buffer(Tail),
                                                        Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        std::size_t ExpectedTailBytes;
        if (Cancel)
        {
            ExpectedTailBytes = 0U;
        }
        else
        {
            ExpectedTailBytes = Wire.size() - Prefix.size();
        }
        EXPECT_EQ(TailBytes, ExpectedTailBytes);
        if (!Cancel && TailBytes == Wire.size() - Prefix.size())
            EXPECT_TRUE(std::equal(Tail.begin(), Tail.begin() + static_cast<std::ptrdiff_t>(TailBytes),
                                   Wire.begin() + static_cast<std::ptrdiff_t>(Prefix.size())));
        co_await CloseExactWrite(Outer, Inner);
        State.Peer.close(Error);
    }

    /** @brief 短读后的取消保留已读取前缀与底层剩余字节。 */
    auto RunExactRead(ExactWriteScenario& State)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        const std::array Wire{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'}, std::byte{'E'},
                              std::byte{'F'}, std::byte{'G'}, std::byte{'H'}, std::byte{'I'}, std::byte{'J'},
                              std::byte{'K'}, std::byte{'L'}, std::byte{'M'}};
        co_await Net::async_write(State.Peer, Net::buffer(Wire), Net::use_awaitable);
        std::array<std::byte, Wire.size()> Input{};
        Outer->ReadExact(Input,
                         Net::bind_cancellation_slot(
                             State.Cancellation.slot(),
                             [&State](Prism::IoResult Result)
                             {
                                 State.Result = std::move(Result);
                                 ++State.Calls;
                                 Net::post(State.Peer.get_executor(), [&State]
                                           { (void)State.Completed.try_send(boost::system::error_code{}); });
                             }));
        co_await Outer->WaitReady();
        EXPECT_TRUE(std::equal(Input.begin(), Input.begin() + 6, Wire.begin()));
        Outer->MarkCanceled();
        State.Cancellation.emit(Net::cancellation_type::partial);
        Outer->ReleaseHeld();
        co_await State.Completed.async_receive(Net::use_awaitable);
        EXPECT_EQ(State.Calls, 1U);
        EXPECT_EQ(State.Result.Bytes, 6U);
        EXPECT_EQ(State.Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(State.Result.Failure.Native);
        EXPECT_EQ(Outer->StartsAfterCancel(), 0U);
        const auto StoppedAtPrefix = State.Result.Bytes == 6U && Outer->StartsAfterCancel() == 0U;
        if (StoppedAtPrefix)
        {
            std::array<std::byte, Wire.size() - 6U> Tail{};
            const auto Remaining = co_await Inner->ReadExact(Tail);
            EXPECT_EQ(Remaining.Bytes, Tail.size());
            EXPECT_TRUE(Remaining.Failure.Succeeded());
            EXPECT_TRUE(std::equal(Tail.begin(), Tail.end(), Wire.begin() + 6));
        }
        co_await CloseExactWrite(Outer, Inner);
        boost::system::error_code Error;
        State.Peer.close(Error);
    }

    /** @brief 多缓冲写在第一段完成后取消时保留已交付的前缀字节数。 */
    auto RunScatterWrite(ExactWriteScenario& State, const bool Cancel)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        Prism::Transport::Connector Adapter(Outer);
        const std::array Wire{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'}, std::byte{'E'},
                              std::byte{'F'}, std::byte{'G'}, std::byte{'H'}, std::byte{'I'}, std::byte{'J'},
                              std::byte{'K'}, std::byte{'L'}, std::byte{'M'}};
        const std::array<Net::const_buffer, 2> Buffers{Net::const_buffer(Wire.data(), 6U),
                                                       Net::const_buffer(Wire.data() + 6U, Wire.size() - 6U)};
        Adapter.async_write_some(
            Buffers,
            Net::bind_cancellation_slot(
                State.Cancellation.slot(),
                [&State](boost::system::error_code Error, const std::size_t Bytes)
                {
                    State.AsioError = Error;
                    State.Result.Bytes = Bytes;
                    ++State.Calls;
                    Net::post(State.Peer.get_executor(),
                              [&State] { (void)State.Completed.try_send(boost::system::error_code{}); });
                }));
        co_await Outer->WaitReady();
        std::array<std::byte, 6> Prefix{};
        EXPECT_EQ(co_await Net::async_read(State.Peer, Net::buffer(Prefix), Net::use_awaitable),
                  Prefix.size());
        EXPECT_TRUE(std::equal(Prefix.begin(), Prefix.end(), Wire.begin()));
        if (Cancel)
        {
            Outer->MarkCanceled();
            State.Cancellation.emit(Net::cancellation_type::partial);
        }
        Outer->ReleaseHeld();
        co_await State.Completed.async_receive(Net::use_awaitable);
        EXPECT_EQ(State.Calls, 1U);
        std::size_t ExpectedBytes;
        if (Cancel)
        {
            ExpectedBytes = Prefix.size();
        }
        else
        {
            ExpectedBytes = Wire.size();
        }
        EXPECT_EQ(State.Result.Bytes, ExpectedBytes);
        boost::system::error_code ExpectedError;
        if (Cancel)
        {
            ExpectedError = boost::system::error_code(Net::error::operation_aborted);
        }
        else
        {
            ExpectedError = boost::system::error_code{};
        }
        EXPECT_EQ(State.AsioError, ExpectedError);
        EXPECT_EQ(Outer->StartsAfterCancel(), 0U);
        EXPECT_TRUE(co_await Outer->WriteShutdown());
        std::array<std::byte, Wire.size()> Tail{};
        boost::system::error_code Error;
        const auto TailBytes = co_await Net::async_read(State.Peer, Net::buffer(Tail),
                                                        Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        std::size_t ExpectedTailBytes;
        if (Cancel)
        {
            ExpectedTailBytes = 0U;
        }
        else
        {
            ExpectedTailBytes = Wire.size() - Prefix.size();
        }
        EXPECT_EQ(TailBytes, ExpectedTailBytes);
        if (!Cancel && TailBytes == Wire.size() - Prefix.size())
            EXPECT_TRUE(std::equal(Tail.begin(), Tail.begin() + static_cast<std::ptrdiff_t>(TailBytes),
                                   Wire.begin() + static_cast<std::ptrdiff_t>(Prefix.size())));
        co_await CloseExactWrite(Outer, Inner);
        State.Peer.close(Error);
    }

    /**
     * @brief 挂起真实 socket 多缓冲读后，通过关联槽取消并等待退栈。
     * @param State 借用的场景状态。
     * @param Type 向关联取消槽发出的取消类型。
     * @return 执行取消场景检查的异步任务。
     * @note State 须在任务及其相关回调结束前保持有效。
     */
    auto RunScatterReadCancel(ExactWriteScenario& State, const Net::cancellation_type Type)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        Prism::Transport::Connector Adapter(Outer);
        std::array<std::byte, 4> Input{};
        const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(Input.data(), 2U),
                                                         Net::buffer(Input.data() + 2U, 2U)};
        Adapter.async_read_some(
            Buffers,
            Net::bind_cancellation_slot(
                State.Cancellation.slot(),
                [&State](boost::system::error_code Error, const std::size_t Bytes)
                {
                    State.AsioError = Error;
                    State.Result.Bytes = Bytes;
                    ++State.Calls;
                    Net::post(State.Peer.get_executor(),
                              [&State] { (void)State.Completed.try_send(boost::system::error_code{}); });
                }));
        co_await Outer->WaitReadStarted();
        auto TimedOut = std::make_shared<bool>(false);
        Net::steady_timer Watchdog(State.Peer.get_executor(), std::chrono::seconds(1));
        Watchdog.async_wait(
            [Outer, TimedOut](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    *TimedOut = true;
                    EXPECT_TRUE(Outer->Cancel());
                }
            });
        State.Cancellation.emit(Type);
        co_await State.Completed.async_receive(Net::use_awaitable);
        (void)Watchdog.cancel();
        EXPECT_FALSE(*TimedOut);
        EXPECT_EQ(State.Calls, 1U);
        EXPECT_EQ(State.Result.Bytes, 0U);
        EXPECT_EQ(State.AsioError, Net::error::operation_aborted);
        EXPECT_TRUE(std::all_of(Input.begin(), Input.end(),
                                [](const std::byte Value) { return Value == std::byte{}; }));
        if (!*TimedOut)
        {
            const std::array Wire{std::byte{'P'}, std::byte{'E'}, std::byte{'E'}, std::byte{'R'}};
            co_await Net::async_write(State.Peer, Net::buffer(Wire), Net::use_awaitable);
            std::array<std::byte, Wire.size()> Remaining{};
            const auto Result = co_await Inner->ReadExact(Remaining);
            EXPECT_EQ(Result.Bytes, Wire.size());
            EXPECT_TRUE(Result.Failure.Succeeded());
            EXPECT_EQ(Remaining, Wire);
        }
        co_await CloseExactWrite(Outer, Inner);
        boost::system::error_code Error;
        State.Peer.close(Error);
    }

    /** @brief 已读取前缀与注入的 EOF 同时交付，取消不能抹掉该回执。 */
    auto RunScatterReadProgress(ExactWriteScenario& State)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        Outer->SetGateBytes(2U);
        Outer->SetExactReadBeforeGate();
        Prism::Transport::Connector Adapter(Outer);
        const std::array Wire{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'}};
        co_await Net::async_write(State.Peer, Net::buffer(Wire), Net::use_awaitable);
        std::array<std::byte, 4> Input{};
        const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(Input.data(), 1U),
                                                         Net::buffer(Input.data() + 1U, 3U)};
        Adapter.async_read_some(
            Buffers,
            Net::bind_cancellation_slot(
                State.Cancellation.slot(),
                [&State](boost::system::error_code Error, const std::size_t Bytes)
                {
                    State.AsioError = Error;
                    State.Result.Bytes = Bytes;
                    ++State.Calls;
                    Net::post(State.Peer.get_executor(),
                              [&State] { (void)State.Completed.try_send(boost::system::error_code{}); });
                }));
        co_await Outer->WaitReady();
        Outer->MarkCanceled();
        State.Cancellation.emit(Net::cancellation_type::partial);
        Outer->SetHeldFailure({Prism::Fault::Code::Eof});
        Outer->ReleaseHeld();
        co_await State.Completed.async_receive(Net::use_awaitable);
        EXPECT_EQ(State.Calls, 1U);
        EXPECT_EQ(State.Result.Bytes, 2U);
        EXPECT_EQ(State.AsioError, Net::error::eof);
        EXPECT_EQ(Input[0], Wire[0]);
        EXPECT_EQ(Input[1], Wire[1]);
        EXPECT_EQ(Input[2], std::byte{});
        EXPECT_EQ(Input[3], std::byte{});
        EXPECT_EQ(Outer->StartsAfterCancel(), 0U);
        std::array<std::byte, 2> Remaining{};
        const auto Result = co_await Inner->ReadExact(Remaining);
        EXPECT_EQ(Result.Bytes, Remaining.size());
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Remaining[0], Wire[2]);
        EXPECT_EQ(Remaining[1], Wire[3]);
        co_await CloseExactWrite(Outer, Inner);
        boost::system::error_code Error;
        State.Peer.close(Error);
    }

    /** @brief 运行完整的 socket 与关闭生命周期。 */
    auto VerifyExactWrite(const ExactWriteMode Mode)
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunExactWrite(State, Mode),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /** @brief 驱动短读取消场景直至 socket 和回调退出。 */
    auto VerifyExactRead()
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunExactRead(State),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /** @brief 驱动 Connector 多缓冲取消场景直至所有回调退出。 */
    auto VerifyScatterWrite(const bool Cancel)
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunScatterWrite(State, Cancel),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /** @brief 验证关联取消槽唤醒真正挂起的多缓冲 socket 读。 */
    auto VerifyScatterReadCancel(const Net::cancellation_type Type)
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunScatterReadCancel(State, Type),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /** @brief 驱动真实短读和注入的同次终态直至两层载体关闭。 */
    auto VerifyScatterReadProgress()
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunScatterReadProgress(State),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }

} // namespace

TEST(Connector, ExactWritePreservesProgressWhenCanceledBetweenShortWrites)
{
    VerifyExactWrite(ExactWriteMode::Canceled);
}

TEST(Connector, ExactWriteGateWithoutCancellationWritesAllBytes)
{
    VerifyExactWrite(ExactWriteMode::Complete);
}

TEST(Connector, ExactWritePreservesStepFailureWhenCancellationAlsoArrives)
{
    VerifyExactWrite(ExactWriteMode::CanceledWithFailure);
}

TEST(Connector, ExactReadPreservesProgressWhenCanceledBetweenShortReads)
{
    VerifyExactRead();
}

TEST(Connector, ScatterWritePreservesProgressWhenCanceledBetweenBuffers)
{
    VerifyScatterWrite(true);
}

TEST(Connector, ScatterWriteGateWithoutCancellationWritesAllBytes)
{
    VerifyScatterWrite(false);
}

TEST(Connector, ScatterReadPendingSocketReceivesPartialCancellation)
{
    VerifyScatterReadCancel(Net::cancellation_type::partial);
}

TEST(Connector, ScatterReadPendingSocketReceivesTerminalCancellation)
{
    VerifyScatterReadCancel(Net::cancellation_type::terminal);
}

TEST(Connector, ScatterReadPreservesBytesAndInjectedEofAfterCancellation)
{
    VerifyScatterReadProgress();
}
