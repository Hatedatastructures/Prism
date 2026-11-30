/**
 * @file BoundaryDispatcher.hpp
 * @brief UDP demux 后的 QUIC/普通 datagram 分发边界。
 */
#pragma once

#include <Prism/Boundary/Quic/QuicPacketGateway.hpp>
#include <Prism/Contract/Ingress/Datagram/Selection.hpp>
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

    enum class BoundaryDispatchStage : std::uint8_t
    {
        PacketReceived,
        QuicAdmissionAccepted,
        QuicAdmissionRejected,
        RawAssociationAccepted,
        DatagramFallback,
        Rejected,
    };

    struct BoundaryDispatchEvent final
    {
        BoundaryDispatchStage Stage{BoundaryDispatchStage::PacketReceived};
        DatagramKind Kind{DatagramKind::Invalid};
        DatagramRoute Route{DatagramRoute::Malformed};
        std::size_t PayloadBytes{0};
    };

    using BoundaryDispatchEventHandler = std::function<void(BoundaryDispatchEvent)>;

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

    struct BoundarySnapshot final
    {
        std::uint64_t QuicPackets{0};
        std::uint64_t DatagramPackets{0};
        std::uint64_t RejectedPackets{0};
    };

    class BoundaryDispatcher final
    {
    public:
        using DatagramHandler = std::function<void(BoundaryPacket)>;

        struct Options final
        {
            /** @brief QUIC readiness/lifecycle 依赖；不参与包路由。 */
            SharedQuicPacketGateway Quic;
            DatagramHandler Datagram;
            /** @brief 同步借用包和代次快照至返回；回调不得保留引用。 */
            std::function<QuicAdmissionDisposition(const BoundaryPacketView&,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)>
                QuicAdmission;
            BoundaryDispatchEventHandler OnEvent;
            /** @brief 只查询既有 QUIC owner；未命中才允许 raw 与 unknown admission。 */
            std::function<QuicAdmissionDisposition(const BoundaryPacketView&)> QuicKnown;
        };

        explicit BoundaryDispatcher(Options OptionsValue);

        /** @brief 同步借用入口包；异步普通数据报消费前创建拥有型副本。 */
        auto Dispatch(const BoundaryPacketView& Packet,
            std::shared_ptr<const Prism::Contract::DatagramIngressSelection> Selection) -> void;

        /** @brief 已有关联的同 owner 有序前缀；余下数据报由调用者重新分类。 */
        [[nodiscard]] auto DispatchKnownBatch(std::span<const BoundaryPacketView> Packets,
            const std::shared_ptr<const Prism::Contract::DatagramIngressSelection>& Selection) -> std::size_t;

        [[nodiscard]] auto Snapshot() const noexcept -> BoundarySnapshot;

    private:
        enum class RawDispatchResult : std::uint8_t
        {
            NotMatched,
            Consumed,
            ReservationFailed,
        };

        [[nodiscard]] auto DispatchRaw(
            const std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot>& Ingress,
            const BoundaryPacketView& Packet) -> RawDispatchResult;

        [[nodiscard]] auto TryDispatchKnown(const BoundaryPacketView& Packet) -> bool;

        auto Reject(const BoundaryPacketView& Packet) noexcept -> void;

        auto Notify(const BoundaryDispatchEvent Event) noexcept -> void;

        auto Notify(const BoundaryDispatchStage Stage, const BoundaryPacketView& Packet) noexcept -> void;

        Options Options_;
        std::atomic<std::uint64_t> QuicPackets_{0};
        std::atomic<std::uint64_t> DatagramPackets_{0};
        std::atomic<std::uint64_t> RejectedPackets_{0};
    };

} // namespace Prism::Boundary
