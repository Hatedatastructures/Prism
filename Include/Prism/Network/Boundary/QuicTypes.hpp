/**
 * @file QuicTypes.hpp
 * @brief Boundary QUIC 注册表的 CID 与诊断值。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Boundary/QuicCid.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>

namespace Prism::Boundary
{
    /** @brief QUIC CID 注册表诊断阶段。 */
    enum class QuicConnectionRegistryStage : std::uint8_t
    {
        /** @brief 收到包的诊断阶段。 */
        PacketReceived,
        /** @brief 无法取得新连接的会话身份。 */
        SessionIdentityUnavailable,
        /** @brief 即将调用连接工厂。 */
        FactoryCalled,
        /** @brief 工厂返回具有身份的连接。 */
        FactoryReturned,
        /** @brief 工厂未返回连接或返回的连接没有身份。 */
        FactoryReturnedNull,
        /** @brief 已调用连接的启动入口。 */
        ServerStarted,
        /** @brief 包被接收的诊断阶段。 */
        ReceiveAccepted,
        /** @brief 包被拒绝的诊断阶段。 */
        ReceiveRejected,
        /** @brief 连接处理对端地址迁移失败。 */
        PeerMigrationFailed,
        /** @brief 对端地址迁移失败后的关闭尝试失败。 */
        PeerMigrationCloseFailed
    };

    /** @brief 一次注册表诊断事件快照。 */
    struct QuicConnectionRegistryEvent final
    {
        /** @brief 本次事件对应的注册表诊断阶段。 */
        QuicConnectionRegistryStage Stage{QuicConnectionRegistryStage::PacketReceived};
        /** @brief 该阶段事件报告的受理标志。 */
        bool Accepted{false};
        /** @brief 发布事件时注册表统计的活动连接数。 */
        std::size_t ActiveConnections{0};
        /** @brief 事件附带的失败值；默认无故障。 */
        Prism::Fault::Failure Failure{};
    };

    /** @brief 接收按值传递的 QUIC 注册表诊断事件的回调类型。 */
    using QuicConnectionRegistryEventHandler = std::function<void(QuicConnectionRegistryEvent)>;

    /**
     * @brief 返回注册表阶段的稳定诊断名称。
     * @param Stage 要转换的诊断阶段。
     * @return 已知阶段的名称；其他枚举值返回 Unknown。
     */
    [[nodiscard]] constexpr auto QuicConnectionRegistryStageName(
        const QuicConnectionRegistryStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case QuicConnectionRegistryStage::PacketReceived:
            return "PacketReceived";
        case QuicConnectionRegistryStage::SessionIdentityUnavailable:
            return "SessionIdentityUnavailable";
        case QuicConnectionRegistryStage::FactoryCalled:
            return "FactoryCalled";
        case QuicConnectionRegistryStage::FactoryReturned:
            return "FactoryReturned";
        case QuicConnectionRegistryStage::FactoryReturnedNull:
            return "FactoryReturnedNull";
        case QuicConnectionRegistryStage::ServerStarted:
            return "ServerStarted";
        case QuicConnectionRegistryStage::ReceiveAccepted:
            return "ReceiveAccepted";
        case QuicConnectionRegistryStage::ReceiveRejected:
            return "ReceiveRejected";
        case QuicConnectionRegistryStage::PeerMigrationFailed:
            return "PeerMigrationFailed";
        case QuicConnectionRegistryStage::PeerMigrationCloseFailed:
            return "PeerMigrationCloseFailed";
        }
        return "Unknown";
    }

} // namespace Prism::Boundary
