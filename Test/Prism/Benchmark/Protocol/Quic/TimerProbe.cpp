/**
 * @file TimerProbe.cpp
 * @brief 比较 Windows Asio steady timer 与高精度 waitable timer 的亚毫秒唤醒误差。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <boost/asio/windows/object_handle.hpp>

#include <Windows.h>
#endif

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numeric>
#include <string_view>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    constexpr std::size_t WarmupIterations = 16U;
    constexpr std::size_t MeasuredIterations = 256U;
    constexpr auto RequestedDelay = std::chrono::microseconds(100);

    /** @brief 保存定时器测试的迟到样本、错误和耗时。 */
    struct TimerResult final
    {
        std::string_view Arm;
        std::vector<double> LatenessMicroseconds;
        std::size_t Errors{0U};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double P50Microseconds{0.0};
        double P95Microseconds{0.0};
        double P99Microseconds{0.0};
        double MaximumMicroseconds{0.0};
    };

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            return 0.0;
        }
        const auto ToTicks = [](const FILETIME Value) -> std::uint64_t
        { return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime; };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#else
        return 0.0;
#endif
    }

    [[nodiscard]] auto Percentile(const std::vector<double>& SortedValues, const double Position) noexcept
        -> double
    {
        if (SortedValues.empty())
        {
            return std::numeric_limits<double>::infinity();
        }
        const auto Index = static_cast<std::size_t>(Position * static_cast<double>(SortedValues.size() - 1U));
        return SortedValues[Index];
    }

    auto Finalize(TimerResult& Result)
        -> void
    {
        auto Sorted = Result.LatenessMicroseconds;
        std::sort(Sorted.begin(), Sorted.end());
        Result.P50Microseconds = Percentile(Sorted, 0.50);
        Result.P95Microseconds = Percentile(Sorted, 0.95);
        Result.P99Microseconds = Percentile(Sorted, 0.99);
        Result.MaximumMicroseconds = std::numeric_limits<double>::infinity();
        if (!Sorted.empty())
        {
            Result.MaximumMicroseconds = Sorted.back();
        }
        for (std::size_t Index = 0U; Index < Result.LatenessMicroseconds.size(); ++Index)
        {
            std::cout << "T312_TIMER_SAMPLE arm=" << Result.Arm << " index=" << Index
                      << " requested_us=" << RequestedDelay.count() << " lateness_us=" << std::fixed
                      << std::setprecision(6) << Result.LatenessMicroseconds[Index] << '\n';
        }
        std::cout << "T312_TIMER_RESULT arm=" << Result.Arm
                  << " samples=" << Result.LatenessMicroseconds.size() << " errors=" << Result.Errors
                  << " wall_s=" << Result.WallSeconds << " cpu_s=" << Result.CpuSeconds
                  << " p50_us=" << Result.P50Microseconds << " p95_us=" << Result.P95Microseconds
                  << " p99_us=" << Result.P99Microseconds << " max_us=" << Result.MaximumMicroseconds << '\n';
    }

#if defined(_WIN32)
    [[nodiscard]] auto RunSteadyTimer()
        -> Net::awaitable<TimerResult>
    {
        TimerResult Result{.Arm = "steady"};
        Result.LatenessMicroseconds.reserve(MeasuredIterations);
        auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor);
        for (std::size_t Index = 0U; Index < WarmupIterations + MeasuredIterations; ++Index)
        {
            const auto Requested = std::chrono::steady_clock::now() + RequestedDelay;
            Timer.expires_at(Requested);
            boost::system::error_code Error;
            co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            const auto Arrived = std::chrono::steady_clock::now();
            if (Error)
            {
                ++Result.Errors;
            }
            if (Index >= WarmupIterations)
            {
                Result.LatenessMicroseconds.push_back(
                    std::chrono::duration<double, std::micro>(Arrived - Requested).count());
            }
        }
        co_return Result;
    }

    [[nodiscard]] auto RunHighResolutionTimer()
        -> Net::awaitable<TimerResult>
    {
        TimerResult Result{.Arm = "high_resolution"};
        Result.LatenessMicroseconds.reserve(MeasuredIterations);
        auto Executor = co_await Net::this_coro::executor;
        const HANDLE Native = ::CreateWaitableTimerExW(
            nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        if (Native == nullptr)
        {
            Result.Errors = WarmupIterations + MeasuredIterations;
            co_return Result;
        }
        Net::windows::object_handle Timer(Executor, Native);
        const auto DelayTicks =
            (std::max)(std::int64_t{1},
                       (std::chrono::duration_cast<std::chrono::nanoseconds>(RequestedDelay).count() + 99) /
                           100);
        for (std::size_t Index = 0U; Index < WarmupIterations + MeasuredIterations; ++Index)
        {
            const auto Requested = std::chrono::steady_clock::now() + RequestedDelay;
            LARGE_INTEGER Due{};
            Due.QuadPart = -DelayTicks;
            if (::SetWaitableTimerEx(Timer.native_handle(), &Due, 0, nullptr, nullptr, nullptr, 0) == 0)
            {
                ++Result.Errors;
                continue;
            }
            boost::system::error_code Error;
            co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            const auto Arrived = std::chrono::steady_clock::now();
            if (Error)
            {
                ++Result.Errors;
            }
            if (Index >= WarmupIterations)
            {
                Result.LatenessMicroseconds.push_back(
                    std::chrono::duration<double, std::micro>(Arrived - Requested).count());
            }
        }
        co_return Result;
    }
#else
    [[nodiscard]] auto RunSteadyTimer()
        -> Net::awaitable<TimerResult>
    {
        co_return TimerResult{.Arm = "steady"};
    }

    [[nodiscard]] auto RunHighResolutionTimer()
        -> Net::awaitable<TimerResult>
    {
        co_return TimerResult{.Arm = "high_resolution"};
    }
#endif

    template <typename OperationFactory>
    [[nodiscard]] auto RunArm(OperationFactory Factory)
        -> TimerResult
    {
        Net::io_context IoContext;
        std::exception_ptr Failure;
        TimerResult Result;
        const auto CpuStarted = ProcessCpuSeconds();
        const auto WallStarted = std::chrono::steady_clock::now();
        Net::co_spawn(IoContext, Factory(),
                      [&Result, &Failure](std::exception_ptr Error, TimerResult Completed)
                      {
                          Failure = std::move(Error);
                          Result = std::move(Completed);
                      });
        IoContext.run();
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        Result.CpuSeconds = (std::max)(0.0, ProcessCpuSeconds() - CpuStarted);
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        Finalize(Result);
        return Result;
    }

    TEST(QuicHighResolutionPumpTimerProbe, HundredMicrosecondDeadline)
    {
#if defined(_WIN32)
        const auto Steady = RunArm([] { return RunSteadyTimer(); });
        const auto HighResolution = RunArm([] { return RunHighResolutionTimer(); });

        ASSERT_EQ(HighResolution.LatenessMicroseconds.size(), MeasuredIterations);
        EXPECT_EQ(Steady.Errors, 0U);
        EXPECT_EQ(HighResolution.Errors, 0U);
        const bool TimingGate = HighResolution.P95Microseconds <= 250.0 &&
            HighResolution.P99Microseconds <= 1000.0 && HighResolution.MaximumMicroseconds <= 10000.0;
        const char* GateText = "FAIL";
        if (TimingGate)
        {
            GateText = "PASS";
        }
        std::cout << "T312_TIMER_GATE result=" << GateText
                  << " p95_limit_us=250 p99_limit_us=1000 max_limit_us=10000\n";
#else
        GTEST_SKIP() << "Windows high-resolution waitable timer probe";
#endif
    }
} // namespace
