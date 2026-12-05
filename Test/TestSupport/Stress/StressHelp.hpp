/**
 * @file StressHelp.hpp
 * @brief 提供压力测试的汇合、弱引用追踪和协程读写辅助。
 * @note 由 Test/Stress/Network/NetworkingStressTest.cpp 包含。
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Stress
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace net = boost::asio;

    /**
     * @brief 收集参与者的到达信号。
     * @details 共享访问须由调用方串行化。
     */
    class Gate
    {
    public:
        /**
         * @brief 创建指定容量的汇合点。
         * @param Executor 通道使用的执行器。
         * @param Total 等待消费的信号数，也是通道容量。
         */
        Gate(net::any_io_executor Executor, std::size_t Total)
            : Ch_(std::move(Executor), Total), Total_(Total)
        {
        }

        /** @brief 尝试发送到达信号；发送失败时丢弃该信号。 */
        auto Arrive()
            -> void
        {
            (void)Ch_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 等待到达信号。
         * @return 收到 Total 个信号后完成；接收异常向调用方传播。
         */
        auto Wait()
            -> net::awaitable<void>
        {
            for (std::size_t I = 0; I < Total_; ++I)
            {
                co_await Ch_.async_receive(net::use_awaitable);
            }
        }

    private:
        /** @brief 接收参与者到达信号的无载荷通道。 */
        net::experimental::channel<void(boost::system::error_code)> Ch_;
        /** @brief Wait 必须接收的到达信号总数。 */
        std::size_t Total_;
    };

    /** @brief 用弱引用追踪测试对象的释放情况。 */
    class LeakTracker
    {
    public:
        /**
         * @brief 用弱引用追踪非空对象。
         * @param Object 待追踪对象；空指针不会增加记录。
         */
        auto Track(const std::shared_ptr<void>& Object)
            -> void
        {
            if (Object)
            {
                Weak_.emplace_back(Object);
            }
        }

        /**
         * @brief 获取追踪记录数，包括已经失效的记录。
         * @return 弱引用记录的数量。
         */
        [[nodiscard]] auto Total() const
            -> std::size_t
        {
            return Weak_.size();
        }

        /**
         * @brief 获取尚未失效的弱引用记录数。
         * @return 尚未失效的弱引用记录数量。
         */
        [[nodiscard]] auto Live() const
            -> std::size_t
        {
            return static_cast<std::size_t>(std::count_if(
                Weak_.begin(), Weak_.end(), [](const auto& Reference) { return !Reference.expired(); }));
        }

        /**
         * @brief 判断所有追踪记录是否均已失效。
         * @return 全部失效或没有记录时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AllReleased() const
            -> bool
        {
            return Live() == 0;
        }

    private:
        /** @brief 已登记但不延长对象寿命的弱引用集合。 */
        std::vector<std::weak_ptr<void>> Weak_;
    };

    /**
     * @brief 驱动测试协程，完成时停止事件循环并传播异常。
     * @tparam Awaitable 测试协程类型。
     * @param Ioc 驱动协程的事件循环。
     * @param Coro 待执行的协程。
     */
    template <typename Awaitable>
    auto RunCoro(net::io_context& Ioc, Awaitable Coro)
        -> void
    {
        std::exception_ptr Failure;
        net::co_spawn(Ioc, std::move(Coro),
                      [&](std::exception_ptr Error)
                      {
                          Failure = Error;
                          Ioc.stop();
                      });
        Ioc.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 尝试读满目标缓冲。
     * @tparam Stream 提供异步读取的流类型。
     * @param Input 输入流；须保持有效直至协程完成。
     * @param Destination 接收数据的缓冲；须保持有效直至协程完成。
     * @return 读满返回 false；发生错误或读到零字节返回 true，缓冲可能已部分写入。
     */
    template <typename Stream>
    auto ReadFull(Stream& Input, std::span<std::byte> Destination)
        -> net::awaitable<bool>
    {
        std::size_t Done = 0;
        while (Done < Destination.size())
        {
            std::error_code ErrorCode;
            const auto N = co_await Input.async_read_some(Destination.subspan(Done), ErrorCode);
            if (ErrorCode || N == 0)
            {
                co_return true;
            }
            Done += N;
        }
        co_return false;
    }

    /**
     * @brief 尝试写出整个源缓冲。
     * @tparam Stream 提供异步写入的流类型。
     * @param Output 输出流；须保持有效直至协程完成。
     * @param Source 源缓冲；须保持有效且不变直至协程完成。
     * @return 写完返回 false；发生错误或写入零字节返回 true，可能已写出部分数据。
     */
    template <typename Stream>
    auto WriteFull(Stream& Output, std::span<const std::byte> Source)
        -> net::awaitable<bool>
    {
        std::size_t Done = 0;
        while (Done < Source.size())
        {
            std::error_code ErrorCode;
            const auto N = co_await Output.async_write_some(Source.subspan(Done), ErrorCode);
            if (ErrorCode || N == 0)
            {
                co_return true;
            }
            Done += N;
        }
        co_return false;
    }

} // namespace Prism::Stress
