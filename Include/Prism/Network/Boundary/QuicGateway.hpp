/**
 * @file QuicGateway.hpp
 * @brief Prism UDP 入口中的 QUIC readiness、预算与 shutdown 边界。
 */
#pragma once

#include <Prism/Network/Boundary/QuicBudget.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>

namespace Prism::Boundary
{

    /** @brief QUIC 网关对外报告的就绪阶段。 */
    enum class QuicReadiness : std::uint8_t
    {
        /** @brief 尚未标记套接字就绪。 */
        Offline,
        /** @brief 已标记套接字就绪。 */
        Socket,
        /** @brief 已标记接收循环就绪。 */
        ReceiveLoop,
        /** @brief 已标记握手就绪。 */
        Handshake,
        /** @brief 已标记协议就绪。 */
        Protocol,
        /** @brief 已进入排空状态。 */
        Draining,
        /** @brief 已关闭网关。 */
        Closed,
        /** @brief 数据包处理发生有界失败。 */
        Failed,
    };

    /** @brief 网关就绪状态与共享预算计数的值快照。 */
    struct QuicPacketGatewayHealth final
    {
        /** @brief 套接字是否标记就绪。 */
        bool SocketReady{false};
        /** @brief 接收循环是否标记就绪。 */
        bool ReceiveLoopReady{false};
        /** @brief 握手是否标记就绪。 */
        bool HandshakeReady{false};
        /** @brief 协议是否标记就绪。 */
        bool ProtocolReady{false};
        /** @brief 是否已进入排空状态。 */
        bool Draining{false};
        /** @brief 是否记录数据包处理失败。 */
        bool BoundedFailure{false};
        /** @brief 共享预算中尚未归还的连接槽数。 */
        std::size_t Connections{0};
        /** @brief 共享预算中累计记录的包数。 */
        std::size_t Packets{0};
        /** @brief 最近报告的就绪阶段。 */
        QuicReadiness Readiness{QuicReadiness::Offline};

        /**
         * @brief 检查网关是否满足所有就绪条件。
         * @return 四项就绪、未排空且无处理失败时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Healthy() const noexcept
            -> bool;
    };

    /** @brief QUIC 网关的共享预算。 */
    struct QuicPacketGatewayOptions final
    {
        /** @brief 必填；由入口 owner 创建，并复用于对应的 connection registry。 */
        std::shared_ptr<QuicBudget> AdmissionBudget;
    };

    /**
     * @brief 维护 QUIC 入口就绪状态、共享预算与关闭状态。
     * @note 对网关状态的访问由调用方在所属执行域串行化。
     */
    class QuicGateway final
    {
    public:
        /**
         * @brief 创建 QUIC 网关。
         * @param OptionsValue 包含非空共享预算及可选回调的配置。
         * @note 未提供预算时抛出 std::invalid_argument。
         */
        explicit QuicGateway(QuicPacketGatewayOptions OptionsValue);

        /** @brief 未关闭、排空或失败时标记套接字就绪。 */
        auto MarkSocketReady() noexcept
            -> void;

        /** @brief 套接字就绪且网关可用时标记接收循环就绪。 */
        auto MarkReceiveLoopReady() noexcept
            -> void;

        /** @brief 接收循环就绪且网关可用时标记握手就绪。 */
        auto MarkHandshakeReady() noexcept
            -> void;

        /** @brief 握手就绪且网关可用时标记协议就绪。 */
        auto MarkProtocolReady() noexcept
            -> void;

        /** @brief 停止直接接入和包处理；不归还已有连接预约。 */
        auto Drain() noexcept
            -> void;

        /** @brief 标记网关关闭，并记录封闭就绪阶段。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 获取网关健康状态和共享预算计数。
         * @return 按值返回状态快照。
         */
        [[nodiscard]] auto Health() const noexcept
            -> QuicPacketGatewayHealth;

        /**
         * @brief 查询共享预算的活动连接槽数。
         * @return 当前尚未归还的槽数，可包含其他共享预算的入口。
         */
        [[nodiscard]] auto ConnectionCount() const noexcept
            -> std::size_t;

        /**
         * @brief 获取网关使用的共享预算。
         * @return 与构造参数相同的预算共享指针。
         */
        [[nodiscard]] auto AdmissionBudget() const noexcept
            -> std::shared_ptr<QuicBudget>;

        /**
         * @brief 获取网关最近报告的就绪阶段。
         * @return 当前就绪阶段。
         */
        [[nodiscard]] auto Readiness() const noexcept
            -> QuicReadiness;

    private:
        /** @brief 共享预算配置。 */
        QuicPacketGatewayOptions Options_;
        /** @brief 套接字就绪标记。 */
        bool SocketReady_{false};
        /** @brief 接收循环就绪标记。 */
        bool ReceiveLoopReady_{false};
        /** @brief 握手就绪标记。 */
        bool HandshakeReady_{false};
        /** @brief 协议就绪标记。 */
        bool ProtocolReady_{false};
        /** @brief 网关排空标记。 */
        bool Draining_{false};
        /** @brief 网关关闭标记。 */
        bool Closed_{false};
        /** @brief 数据包处理失败标记。 */
        bool BoundedFailure_{false};
        /** @brief 最近报告的就绪阶段。 */
        QuicReadiness Readiness_{QuicReadiness::Offline};
    };

    /** @brief 共享持有的 QUIC 网关句柄。 */
    using SharedQuicGate = std::shared_ptr<QuicGateway>;

} // namespace Prism::Boundary
