/**
 * @file RecSupport.hpp
 * @brief Recognition Experiment 用例的共享异步测试辅助。
 */
#pragma once

#include <Test/Experiments/Prism/Runtime/Recognition/Probe/ProbeRec.hpp>
#include <Experiments/Prism/Runtime/Recognition/Route/Route.hpp>
#include <Experiments/Prism/Runtime/Recognition/Scheme/Executor.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <exception>
#include <memory>
#include <string_view>
#include <utility>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;
    namespace experiment = Prism::Recognition::Experiment;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::SharedIoTransport;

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

    /**
     * @brief 用定时等待模拟 recognition 控制事件。
     * @param Executor 定时器使用的执行器。
     * @param Delay 事件交付前等待的时长。
     * @param Event 等待结束后交付的事件。
     * @return 等待定时器完成后返回指定事件；等待异常向调用方传播。
     */
    auto WaitForRecognitionEvent(Net::any_io_executor Executor, std::chrono::milliseconds Delay,
                                 rec::RecognitionControlEvent Event)
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Delay);
        co_await Timer.async_wait(Net::use_awaitable);
        co_return Event;
    }

    static_assert(requires(rec::Experiment::SniRouteTable& Routes) {
        Routes.Add(std::string_view{}, std::string_view{}, Prism::Contract::ProtocolType::Tls);
    });
} // namespace
