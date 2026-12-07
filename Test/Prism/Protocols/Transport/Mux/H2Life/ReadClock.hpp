/** @file ReadClock.hpp @brief H2Mux 读取测试的看门狗及失败转换。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include "../H2Io/WatchDone.hpp"

namespace
{
    /**
     * @brief 将当前异常转换为失败值。
     * @param Exception 待转换的异常；空值表示成功。
     * @return 空异常返回成功，原生异常映射失败，未知异常返回 IoError。
     */
    auto FailureFromException(std::exception_ptr Exception) noexcept
        -> Failure
    {
        if (!Exception)
            return {};
        try
        {
            std::rethrow_exception(std::move(Exception));
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return Failure{Prism::Fault::Code::IoError};
        }
        return {};
    }

    /**
     * @brief 取消看门狗并记录同步异常。
     * @param[in,out] Watchdog 要取消的看门狗定时器。
     * @param[in,out] Completion 接收取消失败的完成回执。
     */
    auto CancelWatchdog(Net::steady_timer& Watchdog, WatchdogCompletion& Completion) noexcept
        -> void
    {
        try
        {
            (void)Watchdog.cancel();
        }
        catch (...)
        {
            Completion.Record(FailureFromException(std::current_exception()));
        }
    }
} // namespace
