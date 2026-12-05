/**
 * @file QuicGate.hpp
 * @brief Prism UDP 入口中的 QUIC readiness、预算与 shutdown 边界。
 */
#pragma once

#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Quic/QuicBudget.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>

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
        /** @brief 共享预算中累计记录的数据报数。 */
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

    /** @brief QUIC 网关的共享预算和数据包回调。 */
    struct QuicPacketGatewayOptions final
    {
        /** @brief 必填；由入口 owner 创建，并复用于对应的 connection registry。 */
        std::shared_ptr<QuicBudget> AdmissionBudget;
        /** @brief 数据报被接纳后同步调用的可选观察回调；包视图仅在回调期间有效。 */
        std::function<void(const BoundaryPacketView&)> OnPacket;
        /** @brief 直接接入处理器之后同步调用的可选分发回调；包视图仅在回调期间有效。 */
        std::function<bool(const BoundaryPacketView&)> Dispatch;
    };

    /**
     * @brief 维护 QUIC 入口就绪状态及可选的单连接接入探针。
     * @note 对网关状态和直接路由的访问由调用方在所属执行域串行化。
     */
    class QuicGate final
    {
    public:
        /**
         * @brief 创建 QUIC 网关。
         * @param OptionsValue 包含非空共享预算及可选回调的配置。
         * @note 未提供预算时抛出 std::invalid_argument。
         */
        explicit QuicGate(QuicPacketGatewayOptions OptionsValue);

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

        /**
         * @brief 为一对一显式接入注册唯一回调探针。
         * @param ConnectionId 用于匹配数据报的连接 ID；调用期间复制。
         * @param Handler 接纳数据报的回调，调用期间借用数据包。
         * @return 注册成功返回 true；输入无效、已有探针或预算不足时返回 false。
         * @note 生产 listener 不调用本方法；包路由唯一由 QuicReg 持有。
         *       内存分配失败时异常向调用方传播。
         */
        [[nodiscard]] auto RegisterConnection(std::span<const std::byte> ConnectionId,
                                              std::function<bool(const BoundaryPacketView&)> Handler)
            -> bool;

        /**
         * @brief 处理直接接入连接的关闭回执并归还预约。
         * @param ConnectionId 已关闭连接的 ID。
         * @return 匹配直接接入连接时返回 true，否则返回 false。
         */
        auto OnConnectionClosed(std::span<const std::byte> ConnectionId)
            -> bool;

        /**
         * @brief 同步借用数据包完成连接查找与接纳，不转移或修改输入所有权。
         * @param Packet 同步借用的数据包；回调不得在调用结束后保留引用。
         * @return 接纳成功返回 true；不匹配、关闭、排空或回调失败时返回 false。
         * @note 观察回调失败时此前处理及接纳计数可能已经发生；调用方须在所属执行域串行调用。
         *       直接处理和分发回调不得重入关闭或移除当前路由，避免使本次处理借用的路由失效。
         */
        [[nodiscard]] auto Handle(const BoundaryPacketView& Packet)
            -> bool;

        /** @brief 停止直接接入和包处理；不归还已有连接预约。 */
        auto Drain() noexcept
            -> void;

        /** @brief 标记网关关闭，并归还直接接入探针的预约。 */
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
        /** @brief 直接接入允许的连接 ID 最大字节数。 */
        static constexpr std::size_t MaxConnectionIdLength = 20U;

        /**
         * @brief 显式直接接入的单条回调探针。
         * @details 生产路由由 Registry 持有。
         */
        struct DirectRoute final
        {
            /** @brief 用于匹配数据报的连接 ID。 */
            QuicCid ConnectionId;
            /** @brief 处理匹配数据报的回调。 */
            std::function<bool(const BoundaryPacketView&)> Handler;
            /** @brief 持有直到连接关闭的准入预约。 */
            std::shared_ptr<QuicBudget::Reservation> Admission;
        };

        /**
         * @brief 将连接 ID 字节复制为固定容量键。
         * @param ConnectionId 待复制的 ID 字节。
         * @return 输入超过容量时返回空键，否则返回复制的键。
         */
        [[nodiscard]] static auto MakeCidKey(std::span<const std::byte> ConnectionId)
            -> QuicCid;

        /** @brief 记录处理失败并更新就绪阶段。 */
        auto MarkBoundedFailure() noexcept
            -> void;

        /** @brief 共享预算与数据报回调。 */
        QuicPacketGatewayOptions Options_;
        /** @brief 可选的单连接直接接入探针。 */
        std::optional<DirectRoute> DirectRoute_;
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
    using SharedQuicGate = std::shared_ptr<QuicGate>;

} // namespace Prism::Boundary
