/**
 * @file DgramDisp.hpp
 * @brief UDP demux 后的 QUIC/普通 datagram 分发边界。
 */
#pragma once

#include <Prism/Boundary/Quic/QuicGate.hpp>
#include <Prism/Contract/Ingress/Datagram/DgramSel.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string_view>

namespace Prism::Boundary
{

    /** @brief 数据报在边界分发时报告的阶段。 */
    enum class BoundaryDispatchStage : std::uint8_t
    {
        /** @brief 收到入口数据报。 */
        PacketReceived,
        /** @brief 已由 QUIC 准入或已有连接接管。 */
        QuicAdmissionAccepted,
        /** @brief QUIC 准入未接管数据报。 */
        QuicAdmissionRejected,
        /** @brief 已由原始数据报关联接管。 */
        RawAssociationAccepted,
        /** @brief 进入普通数据报回落路径。 */
        DatagramFallback,
        /** @brief 数据报被拒绝。 */
        Rejected,
    };

    /** @brief 一次边界分发事件及其数据报分类。 */
    struct BoundaryDispatchEvent final
    {
        /** @brief 当前分发阶段。 */
        BoundaryDispatchStage Stage{BoundaryDispatchStage::PacketReceived};
        /** @brief 数据报分类类型。 */
        DatagramKind Kind{DatagramKind::Invalid};
        /** @brief 分类器选择的路由。 */
        DatagramRoute Route{DatagramRoute::Malformed};
        /** @brief 数据报载荷字节数。 */
        std::size_t PayloadBytes{0};
    };

    /** @brief 接收边界分发事件的同步回调。 */
    using BoundaryDispatchEventHandler = std::function<void(BoundaryDispatchEvent)>;

    /**
     * @brief 获取分发阶段的稳定名称。
     * @param Stage 待查询的阶段。
     * @return 静态存储的名称；未知值返回 Unknown。
     */
    [[nodiscard]] constexpr auto BoundaryDispatchStageName(const BoundaryDispatchStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case BoundaryDispatchStage::PacketReceived:
            return "PacketReceived";
        case BoundaryDispatchStage::QuicAdmissionAccepted:
            return "QuicAdmissionAccepted";
        case BoundaryDispatchStage::QuicAdmissionRejected:
            return "QuicAdmissionRejected";
        case BoundaryDispatchStage::RawAssociationAccepted:
            return "RawAssociationAccepted";
        case BoundaryDispatchStage::DatagramFallback:
            return "DatagramFallback";
        case BoundaryDispatchStage::Rejected:
            return "Rejected";
        }
        return "Unknown";
    }

    /** @brief 分发器累计处理的数据报计数。 */
    struct BoundarySnapshot final
    {
        /** @brief 已由 QUIC 接管的数据报数。 */
        std::uint64_t QuicPackets{0};
        /** @brief 已进入普通数据报路径的数据报数。 */
        std::uint64_t DatagramPackets{0};
        /** @brief 被拒绝的数据报数。 */
        std::uint64_t RejectedPackets{0};
    };

    /** @brief 根据当前入口选择分发 QUIC 和普通数据报。 */
    class DgramDisp final
    {
    public:
        /** @brief 接管普通数据报的同步回调。 */
        using DatagramHandler = std::function<void(BoundaryPacket)>;

        /** @brief 分发器使用的入口依赖和回调。 */
        struct Options final
        {
            /** @brief QUIC readiness/lifecycle 依赖；不参与包路由。 */
            SharedQuicGate Quic;
            /** @brief 普通数据报回落回调，按值接管数据报。 */
            DatagramHandler Datagram;
            /** @brief 同步借用包和代次快照至返回；回调不得保留引用。 */
            std::function<QuicAdmissionDisposition(
                const BoundaryPacketView&,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)>
                QuicAdmission;
            /** @brief 可选的分发事件回调。 */
            BoundaryDispatchEventHandler OnEvent;
            /** @brief 只查询既有 QUIC owner；未命中才允许 raw 与 unknown admission。 */
            std::function<QuicAdmissionDisposition(const BoundaryPacketView&)> QuicKnown;
        };

        /**
         * @brief 保存入口依赖和分发回调。
         * @param OptionsValue 按值接收的配置。
         */
        explicit DgramDisp(Options OptionsValue);

        /**
         * @brief 分发一个入口数据报。
         * @param Packet 同步借用的入口包；普通数据报消费前创建拥有型副本。
         * @param Selection 按值接收的代次入口选择，可为空。
         * @note 事件观察回调异常被忽略；接入、关联或回落回调及复制数据的异常向调用方传播。
         */
        auto Dispatch(const BoundaryPacketView& Packet,
                      std::shared_ptr<const Prism::Contract::DgramSel> Selection)
            -> void;

        /**
         * @brief 批量分发已有数据报关联的同 owner 有序前缀。
         * @param Packets 调用期间借用的数据报视图。
         * @param Selection 调用期间借用的代次入口选择。
         * @return 已接管的前缀数据报数；不足两个包、选择无效或无法找到同 owner 前缀时返回零。
         * @note 余下数据报由调用者重新分类；复制、关联查询或消费异常向调用方传播。
         */
        [[nodiscard]] auto
        DispatchKnownBatch(std::span<const BoundaryPacketView> Packets,
                           const std::shared_ptr<const Prism::Contract::DgramSel>& Selection)
            -> std::size_t;

        /**
         * @brief 读取各类分发计数。
         * @return 各原子计数分别读取的快照；并发更新时不保证同一时刻。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> BoundarySnapshot;

    private:
        /** @brief 原始数据报分发结果。 */
        enum class RawDispatchResult : std::uint8_t
        {
            /** @brief 没有绑定接管数据报。 */
            NotMatched,
            /** @brief 数据报已被绑定接管。 */
            Consumed,
            /** @brief 匹配到新绑定，但代次预约失败。 */
            ReservationFailed,
        };

        /**
         * @brief 依次尝试旧关联、当前关联和新原始数据报绑定。
         * @param Ingress 调用期间借用的入口快照，可为空。
         * @param Packet 调用期间借用的数据报视图。
         * @return 返回是否接管、未匹配或预约失败。
         */
        [[nodiscard]] auto
        DispatchRaw(const std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot>& Ingress,
                    const BoundaryPacketView& Packet)
            -> RawDispatchResult;

        /**
         * @brief 尝试将数据报交给已有 QUIC 连接。
         * @param Packet 调用期间借用的数据报视图。
         * @return 已接管或已拒绝时返回 true，未处理时返回 false。
         */
        [[nodiscard]] auto TryDispatchKnown(const BoundaryPacketView& Packet)
            -> bool;

        /**
         * @brief 记录一次拒绝并通知观察者。
         * @param Packet 调用期间借用的数据报视图。
         */
        auto Reject(const BoundaryPacketView& Packet) noexcept
            -> void;

        /**
         * @brief 调用事件观察者，忽略观察者抛出的异常。
         * @param Event 本次事件。
         */
        auto Notify(const BoundaryDispatchEvent Event) noexcept
            -> void;

        /**
         * @brief 根据阶段和入口包构造并交付事件。
         * @param Stage 当前分发阶段。
         * @param Packet 调用期间借用的数据报视图。
         */
        auto Notify(const BoundaryDispatchStage Stage, const BoundaryPacketView& Packet) noexcept
            -> void;

        /** @brief 持有的入口依赖与回调。 */
        Options Options_;
        /** @brief 已由 QUIC 接管的数据报数。 */
        std::atomic<std::uint64_t> QuicPackets_{0};
        /** @brief 已进入普通数据报路径的数据报数。 */
        std::atomic<std::uint64_t> DatagramPackets_{0};
        /** @brief 被拒绝的数据报数。 */
        std::atomic<std::uint64_t> RejectedPackets_{0};
    };

} // namespace Prism::Boundary
