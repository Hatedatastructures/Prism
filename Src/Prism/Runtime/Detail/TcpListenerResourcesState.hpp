/** @file TcpListenerResourcesState.hpp @brief TCP listener 共享资源的私有状态。 */
#pragma once

#include <Prism/Lifecycle/Task/Registry.hpp>
#include <Prism/Runtime/ListenerConnectionGate.hpp>
#include <Prism/Runtime/Session/Registry.hpp>
#include <Prism/Runtime/TcpListenerResources.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <utility>

namespace Prism::Runtime
{
    struct TcpListenerResources::State final
    {
        State(boost::asio::any_io_executor ExecutorValue, const std::size_t LimitValue)
            : Executor(std::move(ExecutorValue)), MaxConnections(LimitValue),
              ConnectionQuota(
                  std::make_shared<Detail::ListenerConnectionGate::Quota>(MaxConnections, Executor))
        {
        }

        boost::asio::any_io_executor Executor;
        SessionRegistry Registry;
        std::size_t MaxConnections{0};
        std::shared_ptr<Detail::ListenerConnectionGate::Quota> ConnectionQuota;
        /** @brief 仅无 Worker listener 需要时创建并共享的 session runner root。 */
        std::mutex StandaloneCreationMutex;
        std::atomic<std::shared_ptr<Prism::Lifecycle::TaskRegistry>> StandaloneTasks;
        std::atomic<bool> ShutdownRunning{false};
        std::atomic<bool> ShutdownComplete{false};
    };
} // namespace Prism::Runtime
