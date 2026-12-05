/**
 * @file Support.hpp
 * @brief 当前 Recognition 生产接口测试的共享辅助。
 */
#pragma once

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Contract/Ingress/Protocol.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/RecogWire.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /**
     * @brief 驱动测试协程，完成时停止事件循环并传播异常。
     * @tparam Awaitable 测试协程类型。
     * @param Ioc 驱动协程的事件循环。
     * @param Coro 待执行的协程。
     */
    template <typename Awaitable>
    auto RunCoro(Net::io_context& Ioc, Awaitable Coro)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Ioc, std::move(Coro),
                      [&Exception, &Ioc](std::exception_ptr ErrorValue)
                      {
                          Exception = ErrorValue;
                          Ioc.stop();
                      });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }
} // namespace

/**
 * @brief 检查类型是否支持返回字符串视图的识别状态转换。
 * @tparam T 待检查的类型。
 */
template <typename T>
concept HasRecognitionStatusString = requires(T Value) {
    { rec::ToStringView(Value) } -> std::same_as<std::string_view>;
};

/**
 * @brief 检查识别状态对应的稳定诊断名称。
 * @tparam T 用于调用状态名称转换的类型。
 */
template <typename T>
auto ExpectRecognitionStatusStrings()
    -> void
{
    EXPECT_TRUE(HasRecognitionStatusString<T>);
    if constexpr (HasRecognitionStatusString<T>)
    {
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::Accepted)), "accepted");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::NoMatch)), "no_match");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::Ambiguous)), "ambiguous");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::BudgetExceeded)),
                  "budget_exceeded");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::TimedOut)), "timed_out");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::EndOfStream)), "end_of_stream");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::IoError)), "io_error");
        EXPECT_EQ(rec::ToStringView(static_cast<T>(rec::RecognitionStatus::Polluted)), "polluted");
    }
}
