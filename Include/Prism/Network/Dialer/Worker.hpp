/**
 * @file Worker.hpp
 * @brief Worker 所有的 DNS 与 TCP 拨号服务。
 */

#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Target.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <chrono>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Network::Services
{

    namespace Net = boost::asio;

    /** @brief Worker 拨号冷参数：executor、DNS 配置、总 deadline 与族别策略。 */
    struct WorkerDialOptions final
    {
        /** @brief 解析器和拨号器使用的 worker 执行器。 */
        Net::any_io_executor Executor;
        /** @brief 创建解析器时复制的 DNS 配置。 */
        Prism::Network::Dns::Config Dns;
        /** @brief 单次拨号使用的总超时预算。 */
        std::chrono::milliseconds Timeout{std::chrono::seconds(10)};
        /** @brief 是否允许使用 IPv6 拨号候选。 */
        bool EnableIpv6{true};
        /** @brief 接收拨号阶段观测的所有者。 */
        Prism::Network::Dialer::ObservationOwner Observation{};
        /** @brief 出站目标 IP 地址访问策略。 */
        OutboundPolicy Outbound{OutboundPolicy::AllowAll};
    };

    /**
     * @class WorkerDial
     * @brief Worker 拥有的唯一拨号端口；内部只使用一个 Dialer engine 与一个 Resolver。
     */
    class WorkerDial final
    {
    public:
        /**
         * @brief 创建 worker 的解析器和拨号引擎。
         * @param Options 按值接收的执行器、DNS 和拨号参数。
         */
        explicit WorkerDial(WorkerDialOptions Options);

        /**
         * @brief 使用 worker 执行域拨号并移交已连接 socket。
         * @param Target 按值提交的目标。
         * @return 成功返回 socket；取消、超时或拨号失败时返回错误。
         * @details 取消时等待已启动的候选退栈。
         * @note 调用者须保活本对象至等待结束；接收方负责 socket 的 I/O、半关闭和最终关闭。
         */
        [[nodiscard]] auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::tcp::socket, Prism::Fault::Failure>>;

        /**
         * @brief admission 已关闭且调用者已排空 Connect 后，等待 Resolver 维护协程真实退栈。
         * @return 等待结束后返回解析器停机结果；缺少解析器或停机失败时返回错误。
         * @note 调用者须保活本对象至等待结束；本操作禁用协程取消。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 借用 worker 持有的解析器所有者。
         * @return 共享指针的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Resolver() const noexcept
            -> const std::shared_ptr<Prism::Network::Dns::Resolver>&
        {
            return Resolver_;
        }

        /**
         * @brief Worker 启动前绑定进程统计 owner；后续各阶段只发送数值报告。
         * @param Owner 按值移交给拨号器的观测所有者。
         */
        auto AttachObservations(Prism::Network::Dialer::ObservationOwner Owner)
            -> void
        {
            Dialer_.AttachObservations(std::move(Owner));
        }

    private:
        /** @brief 此 worker 共享持有的 DNS 解析器。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver_;
        /** @brief 此 worker 使用的 TCP 拨号引擎。 */
        Prism::Network::Dialer::Dialer Dialer_;
        /** @brief 已开始停机时置位，用于拒绝后续拨号入口。 */
        std::atomic<bool> Stopping_{false};
    };

} // namespace Prism::Network::Services
