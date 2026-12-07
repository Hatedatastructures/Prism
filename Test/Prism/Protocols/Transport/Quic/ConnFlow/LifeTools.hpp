/**
 * @file LifeTools.hpp
 * @brief QUIC 生命周期测试的事件循环线程及排空观察。
 */
#pragma once

#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../ConnState/TrafficErr.hpp"

namespace
{
    namespace Net = boost::asio;

    /** @brief 一次 QUIC 关闭操作的结果。 */
    using CloseResult = std::expected<void, Prism::Fault::Failure>;
    /** @brief 一次 QUIC 排空操作的结果。 */
    using DrainResult = std::expected<void, Prism::Fault::Failure>;
    /** @brief 并发测试等待结果的最长时间。 */
    constexpr auto WaitTimeout = std::chrono::seconds{5};

    /** @brief 在独立线程驱动测试事件循环并在析构时等待退出。 */
    class ContextThread final
    {
    public:
        /**
         * @brief 启动专用线程运行事件循环。
         * @param Io 由本对象启动并停止的事件循环，须比本对象存活更久。
         */
        explicit ContextThread(Net::io_context& Io)
            : Io_(Io), Work_(Net::make_work_guard(Io)), Thread_([&Io] { Io.run(); })
        {
        }

        /** @brief 停止事件循环并等待线程退出。 */
        ~ContextThread()
        {
            Work_.reset();
            Thread_.request_stop();
            Io_.stop();
            Thread_.join();
        }

    private:
        /** @brief 专用线程运行的事件循环。 */
        Net::io_context& Io_;
        /** @brief 在析构前保持事件循环工作的守卫。 */
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        /** @brief 运行事件循环的专用线程。 */
        std::jthread Thread_;
    };

    /** @brief 保存排空协程的返回结果和异常。 */
    struct DrainObservation final
    {
        /** @brief 排空协程交付的异常，成功时为空。 */
        std::exception_ptr Exception;
        /** @brief 协程交付后排入的排空结果。 */
        std::optional<DrainResult> Result;
    };
} // namespace
