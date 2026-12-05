/** @file Session.hpp @brief 每个 worker 的 generation-owned 会话服务准备接口。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Services/WorkerDial.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Application
{

    namespace Net = boost::asio;

    /** @brief 准备各 worker 会话服务所需的共享服务和拨号器。 */
    struct WorkerSessionServicesPreparation final
    {
        /** @brief 用于复制公共会话服务的基础值。 */
        Prism::Runtime::SharedSessionServices Base;
        /** @brief 同步准备期间借用的 worker 集合。 */
        Prism::Runtime::WorkGroup* Workers{nullptr};
        /** @brief 同步准备期间借用的各 worker 拨号器。 */
        std::span<const std::shared_ptr<Prism::Network::Services::WorkerDial>> Dials;
    };

    /**
     * @brief 通过指定 worker 拨号服务连接目标。
     * @param Dial 共享持有的拨号服务，须有效。
     * @param Target 要连接的目标，须保持有效直至等待结束。
     * @return 等待连接结束；成功返回流，失败返回拨号错误。
     */
    [[nodiscard]] auto ConnectWorkerDial(std::shared_ptr<Prism::Network::Services::WorkerDial> Dial,
                                         const Prism::Network::Target& Target)
        -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>;

    /**
     * @brief 为每个 worker 准备独立的会话服务值。
     * @param Request 基础服务、worker 集合和对应拨号服务；借用的集合和拨号器数组须在调用期间有效。
     * @return 成功时按 worker 顺序返回服务；输入为空、数量不匹配或资源缺失时返回 Blocked。
     */
    [[nodiscard]] auto MakeWorkerSessionServices(WorkerSessionServicesPreparation Request)
        -> std::expected<std::vector<Prism::Runtime::SessionServices>, Prism::Fault::Failure>;

} // namespace Prism::Application
