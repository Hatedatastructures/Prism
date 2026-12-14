/**
 * @file Tunnel.hpp
 * @brief VLESS 普通 UDP 的固定目标与独立流入/UDP 回包 pump。
 */
#pragma once
#include <Prism/Contracts/Services/PayloadBudget.hpp>

#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Protocols/Common/Packet/Binding.hpp>
#include <Prism/Protocols/Common/Packet/Observer.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Frames.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <vector>

namespace Prism::Vless
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    using Failure = Prism::Fault::Failure;
    using TunnelResult = std::expected<void, Failure>;

    /** @brief 一次 UDP 隧道的转发统计。 */
    struct UdpTunnelSummary final
    {
        /** @brief 已向目标发送的包数。 */
        std::uint64_t Datagrams{0};
        /** @brief 上传的载荷字节数。 */
        std::uint64_t UpBytes{0};
        /** @brief 下载并写回的载荷字节数。 */
        std::uint64_t DownBytes{0};
    };

    /** @brief VLESS 普通 UDP 的握手固定目标与会话服务。 */
    struct UdpTunnelOptions final
    {
        /** @brief 包解析和流量观测服务。 */
        Prism::Contract::DatagramServices Services;
        /** @brief 握手确定的目标地址。 */
        Address Target;
        /** @brief 会话任务标识。 */
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        /** @brief 认证账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 在已认证账户下共享的传输额度。 */
        Prism::Contract::PayloadAccess Budget{};
        /** @brief 首次成功发送后调用的目标观测回调。 */
        std::function<void(const Address&)> OnFirstTarget{};
        /** @brief 会话报告回调，至多调用一次。 */
        std::function<void(const UdpTunnelSummary&)> OnSessionEnd{};
    };

    /**
     * @brief 运行固定目标普通 VLESS UDP 隧道。
     * @details 入站帧和 UDP 回包分别由协程处理。
     */
    class UdpTunnel final : public Prism::Contract::DatagramSession,
                            public Prism::Contract::TransportAction,
                            public std::enable_shared_from_this<UdpTunnel>
    {
    public:
        /**
         * @brief 接收协议流与隧道配置。
         * @param Stream 共享持有的协议流；空流或无执行器时抛出异常。
         * @param Options 固定目标、服务和观测回调。
         */
        explicit UdpTunnel(std::shared_ptr<Conn<>> Stream, UdpTunnelOptions Options);

        /**
         * @brief 运行固定目标 UDP 隧道。
         * @return 等待会话运行结束；成功返回空值，失败返回错误；重复调用返回错误。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /**
         * @brief 获取会话自身的活动 owner。
         * @return 共享活动对象；对象不再由共享指针管理时为空。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override;

        /** @brief 封止新的会话活动。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 获取隧道使用的 strand 执行器。
         * @return 隧道执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 查询隧道及载体是否已物理退休。
         * @return 资源关闭且会话、协议包装和底层载体均已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 请求关闭并排空会话和关联载体。
         * @return 等待本次排空操作结束；成功返回空值，失败返回错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /** @brief 请求取消会话并关闭资源。 */
        auto Cancel() noexcept
            -> void override;

        /** @brief 请求关闭会话资源。 */
        auto Close() noexcept
            -> void override;

    private:
        /** @brief 读帧与回包协程共享的运行状态。 */
        struct RunState;

        /**
         * @brief 校验协议流并获取其执行器。
         * @param Stream 待检查的协议流。
         * @return 流执行器；流或执行器为空时抛出 invalid_argument。
         */
        [[nodiscard]] static auto RequireStreamExecutor(const std::shared_ptr<Conn<>>& Stream)
            -> Net::any_io_executor;

        /** @brief 在隧道执行器上记录取消并关闭资源。 */
        auto CancelOnExecutor() noexcept
            -> void;

        /** @brief 在隧道执行器上请求关闭资源。 */
        auto CloseOnExecutor() noexcept
            -> void;

        /**
         * @brief 执行隧道运行逻辑。
         * @return 等待运行结束，返回运行结果。
         */
        auto Execute()
            -> Net::awaitable<TunnelResult>;

        /**
         * @brief 解析目标并并行驱动入站帧和回包。
         * @return 等待两个方向结束；成功无值，失败返回记录的原因。
         */
        auto RunCore()
            -> Net::awaitable<TunnelResult>;

        /**
         * @brief 解析固定目标。
         * @return 等待解析结束；成功返回端点，失败返回错误。
         */
        [[nodiscard]] auto ResolveTarget()
            -> Net::awaitable<std::expected<Udp::endpoint, Failure>>;

        /**
         * @brief 读取入站帧并向固定目标发送包。
         * @param State 借用的运行状态句柄，须保持有效至协程结束。
         * @param Target 解析后的固定目标。
         * @return 等待读取和发送循环结束，返回运行结果。
         */
        auto ReceiveFrames(const std::shared_ptr<RunState>& State, const Udp::endpoint Target)
            -> Net::awaitable<TunnelResult>;

        /**
         * @brief 接收固定目标的回包并写回协议流。
         * @param State 借用的运行状态句柄，须保持有效至协程结束。
         * @param Target 只接受回包来源匹配此端点。
         * @return 等待接收和写回循环结束，返回运行结果。
         */
        auto SendReplies(const std::shared_ptr<RunState>& State, const Udp::endpoint Target)
            -> Net::awaitable<TunnelResult>;

        /**
         * @brief 检查失败是否为普通关闭引发的取消。
         * @param Cause 待检查的失败。
         * @return 已关闭、未显式取消且错误为 Canceled 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCloseCancellation(const Failure& Cause) const noexcept
            -> bool;

        /**
         * @brief 按运行状态记录需要保留的失败。
         * @param Value 待记录的失败。
         */
        auto RecordFailure(const Failure Value) noexcept
            -> void;

        /** @brief 至多一次调用会话统计回调。 */
        auto Report() noexcept
            -> void;

        /**
         * @brief 至多一次完成流量观测。
         * @param Value 会话结束原因。
         */
        auto CompleteTraffic(const Failure Value) noexcept
            -> void;

        /** @brief 请求关闭 socket 和载体，并记录已观察到的退休状态。 */
        auto CloseResources() noexcept
            -> void;

        /** @brief 共享持有的协议流。 */
        std::shared_ptr<Conn<>> Stream_;
        /** @brief 固定目标、服务和观测配置。 */
        UdpTunnelOptions Options_;
        /** @brief 串行驱动会话状态的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 协议流帧读写器。 */
        UdpFrames Frames_;
        /** @brief 向固定目标收发包的 socket。 */
        Udp::socket Egress_;
        /** @brief 会话运行预约的活动状态。 */
        std::shared_ptr<Prism::Protocols::ProtocolAction> Activity_;
        /** @brief 读帧与回包协程的共享状态。 */
        std::shared_ptr<RunState> RunState_;
        /** @brief 需要保留的运行失败。 */
        Prism::Fault::FailState RunFailure_;
        /** @brief 会话流量观测。 */
        Prism::Foundation::TrafficObservation Observation_;
        /** @brief 会话运行的取消信号。 */
        Net::cancellation_signal Cancellation_;
        /** @brief 回包构建缓冲。 */
        std::vector<std::uint8_t> TxFrame_;
        /** @brief 是否已观察到关闭资源全部退休。 */
        std::atomic<bool> CloseResourcesCompleted_{false};
        /** @brief 已成功发送的包数。 */
        std::uint64_t DatagramCount_{0};
        /** @brief 已向目标发送的载荷字节数。 */
        std::uint64_t SentBytes_{0};
        /** @brief 已写回协议流的回包载荷字节数。 */
        std::uint64_t RecvBytes_{0};
        /** @brief 是否已开始运行。 */
        bool Started_{false};
        /** @brief 运行协程是否已完成核心逻辑。 */
        bool Drained_{false};
        /** @brief 是否已请求关闭资源。 */
        bool Closed_{false};
        /** @brief 是否已请求显式取消。 */
        bool Cancelled_{false};
        /** @brief 是否已处理会话统计回调。 */
        bool Reported_{false};
        /** @brief 是否已完成流量观测。 */
        bool TrafficCompleted_{false};
    };
} // namespace Prism::Vless
