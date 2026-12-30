/**
 * @file TcpData.hpp
 * @brief TCP listener 共享资源的私有状态。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Runtime/Control/ConnectionGate.hpp>
#include <Prism/Runtime/Network/TcpResources.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 保存多个监听器共享的注册表、连接配额和停机状态。 */
    struct TcpRes::State final
    {
        /**
         * @brief 创建连接配额并保存共享资源的执行器。
         * @param ExecutorValue 按值接收的执行器。
         * @param LimitValue 共享连接配额上限。
         */
        State(boost::asio::any_io_executor ExecutorValue, const std::size_t LimitValue)
            : Executor(std::move(ExecutorValue)), MaxConnections(LimitValue),
              ConnectionQuota(std::make_shared<Detail::ConnectionGate::Quota>(MaxConnections, Executor))
        {
        }

        /** @brief 共享配额及独立任务表使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 共享会话注册表。 */
        SessionRegistry Registry;
        /** @brief 允许的并发连接数上限。 */
        std::size_t MaxConnections{0};
        /** @brief 监听器共享的连接配额与排空屏障。 */
        std::shared_ptr<Detail::ConnectionGate::Quota> ConnectionQuota;
        /** @brief 串行化无 worker 监听器的独立任务表创建。 */
        std::mutex StandaloneCreationMutex;
        /** @brief 无 worker 监听器按需创建并共享的会话任务表。 */
        std::atomic<std::shared_ptr<Prism::Lifecycle::TaskRegistry>> StandaloneTasks;
        /** @brief 是否已有资源停机尝试在运行。 */
        std::atomic<bool> ShutdownRunning{false};
        /** @brief 共享注册表、连接配额和独立任务已成功排空。 */
        std::atomic<bool> ShutdownComplete{false};
    };
} // namespace Prism::Runtime
