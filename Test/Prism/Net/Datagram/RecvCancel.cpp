/**
 * @file RecvCancel.cpp
 * @brief 判别 UDP wait/receive 与 direct receive 在 deadline、父取消和关闭下的收束。
 */
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    constexpr std::size_t MaxDatagramSize = 65535U;
    constexpr std::size_t DeadlineIterations = 256U;
    constexpr std::size_t CancellationIterations = 1024U;
    constexpr std::size_t CloseIterations = 256U;
    constexpr auto ReceiveDeadline = std::chrono::milliseconds{2};
    constexpr auto RaceWatchdog = std::chrono::milliseconds{250};

    /** @brief 记录接收操作的完成状态、字节数及失败。 */
    struct OperationState final
    {
        bool Completed{false};
        std::size_t Received{0U};
        boost::system::error_code Error;
        std::exception_ptr Failure;
    };

    /** @brief 记录一次接收取消场景的发送、期限和关闭结果。 */
    struct Observation final
    {
        bool SendFailed{false};
        bool DeadlineWon{false};
        bool WatchdogFired{false};
        bool CloseRequested{false};
        bool Completed{false};
        std::size_t Received{0U};
        boost::system::error_code Error;
        std::exception_ptr Failure;
    };

    /** @brief 汇总直接接收取消场景的执行次数及各类结果。 */
    struct Summary final
    {
        std::size_t Runs{0U};
        std::size_t SendFailures{0U};
        std::size_t DeadlineWins{0U};
        std::size_t WatchdogFires{0U};
        std::size_t CloseRequests{0U};
        std::size_t Completions{0U};
        std::size_t CancellationErrors{0U};
        std::size_t Failures{0U};
    };

    template <class Result>
    auto RunAwaitable(Net::io_context& Io, Net::awaitable<Result> Work)
        -> Result
    {
        std::optional<Result> Value;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Work),
                      [&Value, &Failure](std::exception_ptr Error, Result Output)
                      {
                          Failure = std::move(Error);
                          Value.emplace(std::move(Output));
                      });
        Io.run();
        if (Failure)
            std::rethrow_exception(Failure);
        if (!Value)
            throw std::runtime_error("cancellation probe produced no result");
        return std::move(*Value);
    }

    /**
     * @brief 先等待可读并查询可用字节，再执行一次数据报接收。
     * @param Socket 借用的 socket，须存活至协程完成。
     * @param State 借用的结果槽位，须存活至协程完成。
     * @return 等待读取结束，或等待、查询出错后记录结果。
     */
    auto BaselineWaitThenReceive(Udp::socket& Socket, OperationState& State)
        -> Net::awaitable<void>
    {
        co_await Socket.async_wait(Udp::socket::wait_read,
                                   Net::redirect_error(Net::use_awaitable, State.Error));
        if (State.Error)
        {
            State.Completed = true;
            co_return;
        }

        const auto Available = Socket.available(State.Error);
        if (State.Error)
        {
            State.Completed = true;
            co_return;
        }

        const auto ReceiveSize = (std::min)(Available, MaxDatagramSize);
        std::vector<std::uint8_t> Payload(ReceiveSize);
        Udp::endpoint Source;
        State.Received = co_await Socket.async_receive_from(
            Net::buffer(Payload), Source, Net::redirect_error(Net::use_awaitable, State.Error));
        State.Completed = true;
    }

    /**
     * @brief 直接发起一次数据报接收并记录完成结果。
     * @param Socket 借用的 socket，须存活至协程完成。
     * @param State 借用的结果槽位，须存活至协程完成。
     * @return 等待接收结束并记录字节数与错误码。
     */
    auto DirectReceive(Udp::socket& Socket, OperationState& State)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, MaxDatagramSize> Payload{};
        Udp::endpoint Source;
        State.Received = co_await Socket.async_receive_from(
            Net::buffer(Payload), Source, Net::redirect_error(Net::use_awaitable, State.Error));
        State.Completed = true;
    }

    auto RunReceive(const bool Direct, Udp::socket& Socket, OperationState& State)
        -> Net::awaitable<void>
    {
        if (Direct)
            co_await DirectReceive(Socket, State);
        else
            co_await BaselineWaitThenReceive(Socket, State);
    }

    auto MakeSockets(const Net::any_io_executor Executor, Udp::socket& Client, Udp::socket& Target)
        -> boost::system::error_code
    {
        boost::system::error_code Error;
        Client = Udp::socket(Executor);
        Target = Udp::socket(Executor);
        Client.open(Udp::v4(), Error);
        if (!Error)
            Client.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), Error);
        if (!Error)
            Target.open(Udp::v4(), Error);
        if (!Error)
            Target.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), Error);
        return Error;
    }

    auto RaceOnce(const bool Direct, const std::uint8_t Marker)
        -> Net::awaitable<Observation>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Udp::socket Client(Executor);
        Udp::socket Target(Executor);
        Observation Result;
        auto Error = MakeSockets(Executor, Client, Target);
        if (Error)
        {
            Result.SendFailed = true;
            co_return Result;
        }

        std::array<std::uint8_t, 512U> Payload{};
        Payload.fill(Marker);
        (void)co_await Client.async_send_to(Net::buffer(Payload), Target.local_endpoint(),
                                            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            Result.SendFailed = true;
            co_return Result;
        }

        OperationState State;
        Net::steady_timer Deadline(Executor, ReceiveDeadline);
        Net::steady_timer Watchdog(Executor, RaceWatchdog);
        boost::system::error_code TimerError;
        Watchdog.async_wait(
            [&Result, &Client](const boost::system::error_code WatchdogError)
            {
                if (WatchdogError)
                    return;
                Result.WatchdogFired = true;
                boost::system::error_code Ignored;
                Client.close(Ignored);
            });

        using Net::experimental::awaitable_operators::operator||;
        const auto Race = co_await (RunReceive(Direct, Client, State) ||
                                    Deadline.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
        (void)Watchdog.cancel();
        (void)Deadline.cancel();

        Result.DeadlineWon = Race.index() == 1U;
        Result.Completed = State.Completed;
        Result.Received = State.Received;
        Result.Error = State.Error;
        Result.Failure = State.Failure;
        co_return Result;
    }

    auto RunDeadlineMatrix(const bool Direct)
        -> Net::awaitable<Summary>
    {
        Summary Result;
        for (std::size_t Index = 0U; Index < DeadlineIterations; ++Index)
        {
            const auto Observation = co_await RaceOnce(Direct, static_cast<std::uint8_t>(Index));
            ++Result.Runs;
            if (Observation.SendFailed)
            {
                ++Result.SendFailures;
            }
            if (Observation.DeadlineWon)
            {
                ++Result.DeadlineWins;
            }
            if (Observation.WatchdogFired)
            {
                ++Result.WatchdogFires;
            }
            if (Observation.Completed)
            {
                ++Result.Completions;
            }
            if (Observation.Error == Net::error::operation_aborted)
            {
                ++Result.CancellationErrors;
            }
            if (Observation.Failure)
            {
                ++Result.Failures;
            }
            if (Observation.SendFailed || Observation.WatchdogFired || !Observation.DeadlineWon ||
                !Observation.Completed)
                break;
        }
        co_return Result;
    }

    auto CancellationOnce(const bool Direct)
        -> Net::awaitable<Observation>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Udp::socket Socket(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto State = std::make_shared<OperationState>();
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Executor, 1U);
        Net::cancellation_signal Signal;
        Net::steady_timer Watchdog(Executor, RaceWatchdog);
        Observation Result;
        Watchdog.async_wait(
            [&Result, &Socket](const boost::system::error_code WatchdogError)
            {
                if (WatchdogError)
                    return;
                Result.WatchdogFired = true;
                boost::system::error_code Ignored;
                Socket.close(Ignored);
            });
        Net::co_spawn(Executor, RunReceive(Direct, Socket, *State),
                      Net::bind_cancellation_slot(Signal.slot(),
                                                  [State, Done](std::exception_ptr Failure)
                                                  {
                                                      State->Failure = std::move(Failure);
                                                      (void)Done->try_send(boost::system::error_code{});
                                                  }));
        Net::post(Executor, [&Signal] { Signal.emit(Net::cancellation_type::all); });

        boost::system::error_code DoneError;
        (void)co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
        (void)Watchdog.cancel();
        Result.Completed = State->Completed;
        Result.Received = State->Received;
        Result.Error = State->Error;
        Result.Failure = State->Failure;
        co_return Result;
    }

    auto RunCancellationMatrix(const bool Direct)
        -> Net::awaitable<Summary>
    {
        Summary Result;
        for (std::size_t Index = 0U; Index < CancellationIterations; ++Index)
        {
            const auto Observation = co_await CancellationOnce(Direct);
            ++Result.Runs;
            if (Observation.WatchdogFired)
            {
                ++Result.WatchdogFires;
            }
            if (Observation.Completed)
            {
                ++Result.Completions;
            }
            if (Observation.Error == Net::error::operation_aborted)
            {
                ++Result.CancellationErrors;
            }
            if (Observation.Failure)
            {
                ++Result.Failures;
            }
            if (Observation.WatchdogFired || !Observation.Completed)
                break;
        }
        co_return Result;
    }

    auto CloseOnce(const bool Direct)
        -> Net::awaitable<Observation>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Udp::socket Socket(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        OperationState State;
        Net::steady_timer Close(Executor, ReceiveDeadline);
        Observation Result;
        Close.async_wait(
            [&Result, &Socket](const boost::system::error_code CloseError)
            {
                if (CloseError)
                    return;
                Result.CloseRequested = true;
                boost::system::error_code Ignored;
                Socket.close(Ignored);
            });
        co_await RunReceive(Direct, Socket, State);
        (void)Close.cancel();
        Result.Completed = State.Completed;
        Result.Received = State.Received;
        Result.Error = State.Error;
        Result.Failure = State.Failure;
        co_return Result;
    }

    auto RunCloseMatrix(const bool Direct)
        -> Net::awaitable<Summary>
    {
        Summary Result;
        for (std::size_t Index = 0U; Index < CloseIterations; ++Index)
        {
            const auto Observation = co_await CloseOnce(Direct);
            ++Result.Runs;
            if (Observation.CloseRequested)
            {
                ++Result.CloseRequests;
            }
            if (Observation.Completed)
            {
                ++Result.Completions;
            }
            if (Observation.Error == Net::error::operation_aborted)
            {
                ++Result.CancellationErrors;
            }
            if (Observation.Failure)
            {
                ++Result.Failures;
            }
            if (!Observation.CloseRequested || !Observation.Completed)
                break;
        }
        co_return Result;
    }

    auto RunMatrix(const bool Direct, const char* Mode)
        -> Summary
    {
        Net::io_context Io;
        if (std::string_view(Mode) == "deadline")
            return RunAwaitable(Io, RunDeadlineMatrix(Direct));
        if (std::string_view(Mode) == "cancel")
            return RunAwaitable(Io, RunCancellationMatrix(Direct));
        return RunAwaitable(Io, RunCloseMatrix(Direct));
    }

    auto ExpectBaseHealthy(const Summary& Value, const std::size_t ExpectedRuns)
        -> void
    {
        EXPECT_EQ(Value.Runs, ExpectedRuns);
        EXPECT_EQ(Value.SendFailures, 0U);
        EXPECT_EQ(Value.WatchdogFires, 0U);
        EXPECT_EQ(Value.Completions, Value.Runs);
        EXPECT_EQ(Value.CancellationErrors, Value.Runs);
        EXPECT_EQ(Value.Failures, 0U);
    }

    TEST(DatagramReceiveCancellation, DeadlineRetiresBaselineWait)
    {
        const auto Result = RunMatrix(false, "deadline");
        ExpectBaseHealthy(Result, DeadlineIterations);
        EXPECT_EQ(Result.DeadlineWins, DeadlineIterations);
    }

    TEST(DatagramReceiveCancellation, DeadlineRetiresDirectReceive)
    {
        const auto Result = RunMatrix(true, "deadline");
        ExpectBaseHealthy(Result, DeadlineIterations);
        EXPECT_EQ(Result.DeadlineWins, DeadlineIterations);
    }

    TEST(DatagramReceiveCancellation, ParentCancellationRetiresBaselineWait)
    {
        const auto Result = RunMatrix(false, "cancel");
        ExpectBaseHealthy(Result, CancellationIterations);
    }

    TEST(DatagramReceiveCancellation, ParentCancellationRetiresDirectReceive)
    {
        const auto Result = RunMatrix(true, "cancel");
        ExpectBaseHealthy(Result, CancellationIterations);
    }

    TEST(DatagramReceiveCancellation, SocketCloseRetiresBaselineWait)
    {
        const auto Result = RunMatrix(false, "close");
        ExpectBaseHealthy(Result, CloseIterations);
        EXPECT_EQ(Result.CloseRequests, CloseIterations);
    }

    TEST(DatagramReceiveCancellation, SocketCloseRetiresDirectReceive)
    {
        const auto Result = RunMatrix(true, "close");
        ExpectBaseHealthy(Result, CloseIterations);
        EXPECT_EQ(Result.CloseRequests, CloseIterations);
    }
} // namespace
