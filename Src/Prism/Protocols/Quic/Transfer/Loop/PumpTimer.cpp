/**
 * @file PumpTimer.cpp
 * @brief 原生 QUIC 连接亚毫秒级 pacing 与到期定时器实现。
 */
#include <Prism/Protocols/Quic/Engine/State.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#if defined(_WIN32)
#include <Windows.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <utility>

namespace Prism::Quic::Detail
{
    HighResPumpTimer::HighResPumpTimer(Net::any_io_executor Executor)
        : Executor_(std::move(Executor)), Steady_(Executor_)
    {
    }

    auto HighResPumpTimer::Initialize() noexcept
        -> void
    {
#if defined(_WIN32)
        if (HighRes_)
        {
            return;
        }
        const HANDLE Native = ::CreateWaitableTimerExW(nullptr, nullptr,
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        if (Native == nullptr)
        {
            return;
        }
        try
        {
            HighRes_.emplace(Executor_, Native);
        }
        catch (...)
        {
            (void)::CloseHandle(Native);
            HighRes_.reset();
        }
#endif
    }

    auto HighResPumpTimer::Wait(const std::chrono::nanoseconds Delay)
        -> Net::awaitable<boost::system::error_code>
    {
        constexpr auto HighResThreshold = std::chrono::milliseconds{2};
        const auto BoundedDelay = (std::max)(Delay, std::chrono::nanoseconds{1});
        Expiry_ = std::chrono::steady_clock::now() + BoundedDelay;
        boost::system::error_code Error;
#if defined(_WIN32)
        if (BoundedDelay < HighResThreshold && HighRes_)
        {
            const auto DelayTicks = (std::max)(std::int64_t{1}, (BoundedDelay.count() + 99) / 100);
            LARGE_INTEGER Due{};
            Due.QuadPart = -DelayTicks;
            if (::SetWaitableTimerEx(HighRes_->native_handle(), &Due, 0, nullptr, nullptr, nullptr, 0) != 0)
            {
                Armed_ = true;
                UsingHighRes_ = true;
                co_await HighRes_->async_wait(Net::redirect_error(Net::use_awaitable, Error));
                UsingHighRes_ = false;
                Armed_ = false;
                co_return Error;
            }
        }
#endif
        Steady_.expires_at(Expiry_);
        Armed_ = true;
        UsingHighRes_ = false;
        co_await Steady_.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Armed_ = false;
        co_return Error;
    }

    auto HighResPumpTimer::Advance(const std::chrono::steady_clock::time_point Deadline) noexcept
        -> void
    {
        if (!Armed_ || Deadline >= Expiry_)
        {
            return;
        }
        Expiry_ = Deadline;
#if defined(_WIN32)
        constexpr auto HighResThreshold = std::chrono::milliseconds{2};
        const auto Current = std::chrono::steady_clock::now();
        if (UsingHighRes_ && HighRes_)
        {
            std::int64_t DelayTicks = 1;
            if (Deadline > Current)
            {
                const auto RemainingNs =
                    std::chrono::duration_cast<std::chrono::nanoseconds>(Deadline - Current).count();
                DelayTicks = (std::max)(std::int64_t{1}, (RemainingNs + 99) / 100);
            }
            LARGE_INTEGER Due{};
            Due.QuadPart = -DelayTicks;
            (void)::SetWaitableTimerEx(HighRes_->native_handle(), &Due, 0, nullptr, nullptr, nullptr, 0);
            return;
        }
        if (HighRes_ && (Deadline <= Current || (Deadline - Current) < HighResThreshold))
        {
            try
            {
                (void)Steady_.cancel();
            }
            catch (...)
            {
            }
            return;
        }
#endif
        try
        {
            (void)Steady_.expires_at(Deadline);
        }
        catch (...)
        {
        }
    }

    auto HighResPumpTimer::Cancel() noexcept
        -> void
    {
        const bool WasHighRes = UsingHighRes_;
        Armed_ = false;
        UsingHighRes_ = false;
#if defined(_WIN32)
        if (WasHighRes && HighRes_)
        {
            (void)::CancelWaitableTimer(HighRes_->native_handle());
            boost::system::error_code Ignored;
            HighRes_->cancel(Ignored);
        }
#else
        (void)WasHighRes;
#endif
        try
        {
            (void)Steady_.cancel();
        }
        catch (...)
        {
        }
    }

    auto HighResPumpTimer::Reset() noexcept
        -> void
    {
        Cancel();
#if defined(_WIN32)
        if (HighRes_)
        {
            boost::system::error_code Ignored;
            HighRes_->close(Ignored);
            HighRes_.reset();
        }
#endif
    }
} // namespace Prism::Quic::Detail
