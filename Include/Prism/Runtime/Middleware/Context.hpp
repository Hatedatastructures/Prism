/**
 * @file Context.hpp
 * @brief 中间件管线上下文
 * @details DataPlane 是协议接入后的唯一目标、身份、租约和根传输来源。
 *          Context 另外持有出站传输及会话运行服务，中间件原地装饰根传输。
 */

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <variant>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Lifecycle/Task/State.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Transport/PadPolicy.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Contract/Services/FirstTransferObserver.hpp>

namespace Prism::Runtime
{

    class SessionControl;

} // namespace Prism::Runtime

namespace Prism::Transport
{
    class BufferPool;
}

namespace Prism::Middleware
{

    /**
     * @class Context
     * @brief 管线执行上下文
     * @details 协议工厂结果移入 DataPlane；具名访问器直接引用该唯一事实。
     *          Dial 产出的 Outbound 按运行阶段存活，最终关闭由 Session relay 拥有。
     */
    class Context
    {
    public:
        /// 拨号结果唯一拥有原生 socket 或尚未迁移协议使用的传输。
        using DialStream = std::variant<Prism::SharedTransmission, boost::asio::ip::tcp::socket>;
        using DialFn = std::function<boost::asio::awaitable<
            std::expected<DialStream, Prism::Fault::Failure>>(const Prism::Network::Target&)>;
        /// 协议握手后的 typed 数据面；Session 只消费该字段进行分派。
        Prism::Contract::ProtocolDataPlane DataPlane{};
        /// listener 提交的稳定任务身份（值语义，不持有 registry）。
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        std::shared_ptr<Prism::Runtime::SessionControl> Control{};
        /// 上游传输（Dial 中间件产出，relay 中间件消费）
        DialStream Outbound{};
        /// 入站 peer IP；按会话拥有，不放入共享服务配置。
        std::string SourceIp;
        /// 协议专用接入回调的受控名称，供识别结果为 Unknown 时记录 Accept 失败。
        std::string ProtocolNameForLog{};
        /// 流量统计 owner；relay 与 detached 数据面只消费这一份 shared sink。
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic{};
        /// Session 生命周期轨迹观察者；Net relay 每方向首次写出有效数据时最多通知一次。
        std::shared_ptr<Prism::Contract::Services::FirstTransferObserver> FirstTransfer{};
        /// Process 创建并共享给所有 Worker 的运行时池；装饰器不创建会话局部预算池。
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /// 所属 worker 的 relay 字节租约池；池状态只在该 worker 的 executor 使用。
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers{};
        /// 当前 Session 的 worker-owned 出站拨号函数；mux 子流必须继承该 owner。
        DialFn Dial{};
        /// 填充配置（可选，pad 中间件消费）
        struct PadConfig
        {
            bool Enabled{false};
            std::shared_ptr<const Prism::Transport::PadConfig> Policy{}; ///< 冷编译且不可变的数值范围。
        };
        const PadConfig *Pad{nullptr};
        /// 缓冲区大小（relay 中间件消费）
        std::size_t BufferSize{16384};
        /// 管线空闲超时（>0 时 relay 优先使用；0 = 用 relay 构造参数）
        std::chrono::milliseconds Timeout{0};

        /** @brief 移入唯一握手结果；不复制认证或目标事实。 */
        auto SetDataPlane(Prism::Contract::ProtocolDataPlane Value) -> void
        {
            DataPlane = std::move(Value);
        }

        [[nodiscard]] auto Inbound() noexcept -> Prism::SharedTransmission&
        {
            return std::visit([](auto& Root) -> Prism::SharedTransmission&
                { return Root.Transport; }, DataPlane.Root);
        }
        [[nodiscard]] auto Inbound() const noexcept -> const Prism::SharedTransmission&
        {
            return std::visit([](const auto& Root) -> const Prism::SharedTransmission&
                { return Root.Transport; }, DataPlane.Root);
        }
        [[nodiscard]] auto Target() noexcept -> Prism::Network::Target& { return DataPlane.Target; }
        [[nodiscard]] auto Target() const noexcept -> const Prism::Network::Target& { return DataPlane.Target; }
        [[nodiscard]] auto Identity() noexcept -> std::string& { return DataPlane.Identity; }
        [[nodiscard]] auto Identity() const noexcept -> const std::string& { return DataPlane.Identity; }
        [[nodiscard]] auto DisplayIdentity() noexcept -> std::string& { return DataPlane.DisplayIdentity; }
        [[nodiscard]] auto DisplayIdentity() const noexcept -> const std::string& { return DataPlane.DisplayIdentity; }
        [[nodiscard]] auto AccountId() noexcept -> Prism::AccountId& { return DataPlane.AccountId; }
        [[nodiscard]] auto AccountId() const noexcept -> const Prism::AccountId& { return DataPlane.AccountId; }
        [[nodiscard]] auto AccountLease() noexcept -> Prism::Account::AccountLease& { return DataPlane.AccountLease; }
        [[nodiscard]] auto AccountLease() const noexcept -> const Prism::Account::AccountLease& { return DataPlane.AccountLease; }
        [[nodiscard]] auto ProtocolAuthenticated() noexcept -> bool& { return DataPlane.ProtocolAuthenticated; }
        [[nodiscard]] auto ProtocolAuthenticated() const noexcept -> const bool& { return DataPlane.ProtocolAuthenticated; }
        [[nodiscard]] auto PostDial() noexcept -> decltype(DataPlane.PostDial)& { return DataPlane.PostDial; }
        [[nodiscard]] auto IsDatagram() const noexcept -> bool { return DataPlane.IsDatagram(); }

        [[nodiscard]] auto UserForLog() const -> std::string;


    };

} // namespace Prism::Middleware
