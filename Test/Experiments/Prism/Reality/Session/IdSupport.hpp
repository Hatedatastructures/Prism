/**
 * @file IdSupport.hpp
 * @brief IdChannel 实验测试的有主 transport 与完整清理驱动。
 */
#pragma once

#include <TestSupport/Fixtures/Wire/Transport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <exception>
#include <memory>
#include <utility>

namespace Prism::Reality::Detail::Experiments::TestSupport
{
    /** @brief Boost.Asio 网络命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 持有一对内存传输端点的共享所有者。 */
    using Pair = Prism::Testing::OwnedTransportPair;

    /**
     * @brief 创建一对内存传输端点。
     * @param Executor 两端使用的执行器。
     * @return 持有两个端点的共享所有者。
     */
    [[nodiscard]] inline auto MakePair(Net::any_io_executor Executor)
        -> Pair
    {
        return Prism::Testing::MakeOwnedTransportPair(std::move(Executor));
    }

    /**
     * @brief 驱动测试协程并传播其完成异常。
     * @tparam Awaitable 测试协程类型。
     * @param Context 驱动协程的事件循环。
     * @param Operation 待执行的协程。
     */
    template <typename Awaitable>
    inline auto Run(Net::io_context& Context, Awaitable Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Context, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Context.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 驱动测试协程，再检查两个端点的关闭和排空回执。
     * @tparam Awaitable 测试协程类型。
     * @param Context 驱动协程和端点关闭的事件循环。
     * @param Endpoints 需关闭的端点所有者，调用期间保持有效。
     * @param Operation 待执行的协程。
     * @details 协程异常优先于清理异常传播。
     */
    template <typename Awaitable>
    inline auto RunAndClose(Net::io_context& Context, const Pair& Endpoints, Awaitable Operation)
        -> void
    {
        std::exception_ptr Failure;
        try
        {
            Run(Context, std::move(Operation));
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        std::exception_ptr CleanupFailure;

        /** @brief 关闭测试端点并记录清理期间的异常。 */
        struct EndpointCleanup final
        {
            /** @brief 驱动端点关闭的事件循环。 */
            Net::io_context& Context;

            /** @brief 记录首个清理异常的调用方存储。 */
            std::exception_ptr& Failure;

            /**
             * @brief 关闭一个内存流并检查关闭回执。
             * @param Owner 要关闭的内存流共享所有者。
             */
            auto Close(const std::shared_ptr<Prism::MemStream>& Owner) const
                -> void
            {
                try
                {
                    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Context, Owner));
                }
                catch (...)
                {
                    if (!Failure)
                        Failure = std::current_exception();
                }
            }
        };

        const EndpointCleanup Cleanup{Context, CleanupFailure};
        Cleanup.Close(Endpoints.FirstOwner);
        Cleanup.Close(Endpoints.SecondOwner);
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        if (CleanupFailure)
        {
            std::rethrow_exception(CleanupFailure);
        }
    }
} // namespace Prism::Reality::Detail::Experiments::TestSupport
