#pragma once

/**
 * @file HolRuntime.hpp
 * @brief 保存 HOL 回归的路由状态和 io_context 线程集合。
 */

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

#include <cstddef>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "HolCommon.hpp"

namespace
{
    /** @brief 同步保存数据报分发器及入口选择并转交收到的包。 */
    struct RouterState final
    {
        /**
         * @brief 创建绑定线程观察器的路由状态。
         * @param ThreadsValue 用于记录路由回调线程的共享观察器。
         */
        explicit RouterState(std::shared_ptr<ThreadObservation> ThreadsValue)
            : Threads(std::move(ThreadsValue))
        {
        }

        /**
         * @brief 替换后续回调使用的分发器与入口选择。
         * @param DispatcherValue 要持有的共享数据报分发器。
         * @param SelectionValue 要持有并在分发时转交的入口选择。
         */
        auto Set(std::shared_ptr<Boundary::DatagramDispatch> DispatcherValue,
            std::shared_ptr<const Contract::DatagramSelect> SelectionValue)
            -> void
        {
            std::lock_guard Lock{Mutex};
            Dispatcher = std::move(DispatcherValue);
            Selection = std::move(SelectionValue);
        }

        /**
         * @brief 记录控制线程并同步转交一个数据报。
         * @param Packet 仅在调用期间借用的数据报视图。
         * @details 分发器缺失时静默忽略该数据包。
         */
        auto operator()(const Boundary::BoundaryPacketView& Packet)
            -> void
        {
            Threads->Record(ThreadSlot::Control, std::this_thread::get_id());
            std::shared_ptr<Boundary::DatagramDispatch> DispatcherValue;
            std::shared_ptr<const Contract::DatagramSelect> SelectionValue;
            {
                std::lock_guard Lock{Mutex};
                DispatcherValue = Dispatcher;
                SelectionValue = Selection;
            }
            if (DispatcherValue)
            {
                DispatcherValue->Dispatch(Packet, std::move(SelectionValue));
            }
        }

        /** @brief 记录控制线程标识的共享观察器。 */
        std::shared_ptr<ThreadObservation> Threads;

        /** @brief 保护分发器与入口选择的替换及读取。 */
        std::mutex Mutex;

        /** @brief 当前同步分发数据报的分发器。 */
        std::shared_ptr<Boundary::DatagramDispatch> Dispatcher;

        /** @brief 与分发器一起转交的入口选择。 */
        std::shared_ptr<const Contract::DatagramSelect> Selection;
    };

    /** @brief 持有运行 io_context 的工作守卫和线程集合。 */
    struct IoRuntime final
    {
        /**
         * @brief 创建指定线程数并立即启动的 io_context 运行时。
         * @param ThreadCount 同时执行 Io.run() 的线程数。
         */
        explicit IoRuntime(const std::size_t ThreadCount) : Work(Net::make_work_guard(Io))
        {
            for (std::size_t Index = 0; Index < ThreadCount; ++Index)
            {
                Threads.emplace_back([this] { Io.run(); });
            }
        }

        /** @brief 释放工作守卫、停止 io_context 并等待线程退出。 */
        ~IoRuntime()
        {
            Work.reset();
            Io.stop();
        }

        /** @brief 为本运行时提供异步任务的执行上下文。 */
        Net::io_context Io;

        /** @brief 保持 io_context 在工作耗尽后继续运行。 */
        Net::executor_work_guard<Net::io_context::executor_type> Work;

        /** @brief 运行 Io 并在销毁时完成汇合的线程集合。 */
        std::vector<std::jthread> Threads;
    };
} // namespace
