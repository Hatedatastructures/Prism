/**
 * @file GateHelp.hpp
 * @brief 原生 QUIC 发送门控测试共用的 owner、等待者和许可选择。
 */
#pragma once

#include <cstddef>
#include <memory>

#include "../EngBatch/DgSendAcc.hpp"

namespace
{
    /**
     * @brief 从可空数据报提供者取得发送 owner。
     * @param Provider 可空的 native 数据报提供者。
     * @return 提供者非空时返回其 owner，否则返回空共享指针。
     */
    [[nodiscard]] inline auto QuicOwnerOrNull(
        const std::shared_ptr<Prism::Quic::Detail::NativeDatagram>& Provider)
        -> std::shared_ptr<Prism::Quic::Detail::QuicSession>
    {
        if (Provider)
        {
            return Prism::Quic::Detail::DgSendAcc::Owner(*Provider);
        }
        return {};
    }

    /**
     * @brief 按许可门选择等待者查询。
     * @param ReceiptGate 为 true 时查询 receipt waiter。
     * @param Connection 被查询的 native 连接。
     * @return 对应门控是否仍有等待者。
     */
    [[nodiscard]] inline auto QuicHasGateWaiter(const bool ReceiptGate,
        const Prism::Quic::Detail::QuicSession& Connection)
        -> bool
    {
        if (ReceiptGate)
        {
            return Prism::Quic::Detail::DgSendAcc::HasReceiptWaiter(Connection);
        }
        return Prism::Quic::Detail::DgSendAcc::HasWriteWaiter(Connection);
    }

    /**
     * @brief 按许可门取得测试许可。
     * @param ReceiptGate 为 true 时取得 receipt permits。
     * @param Connection 被取许可的 native 连接。
     * @return receipt 许可数或 write 许可的 size_t 结果。
     */
    [[nodiscard]] inline auto QuicTakeGatePermits(const bool ReceiptGate,
        Prism::Quic::Detail::QuicSession& Connection)
        -> std::size_t
    {
        if (ReceiptGate)
        {
            return Prism::Quic::Detail::DgSendAcc::TakeReceiptPermits(Connection);
        }
        return static_cast<std::size_t>(Prism::Quic::Detail::DgSendAcc::TakeWritePermit(Connection));
    }

    /**
     * @brief 按许可门计算预期许可数。
     * @param ReceiptGate 为 true 时返回 receipt 容量。
     * @return receipt 容量或单个 write 许可。
     */
    [[nodiscard]] inline auto QuicExpectedGatePermits(const bool ReceiptGate)
        -> std::size_t
    {
        if (ReceiptGate)
        {
            return Prism::Quic::Detail::DgSendAcc::ReceiptCapacity();
        }
        return 1U;
    }
} // namespace
