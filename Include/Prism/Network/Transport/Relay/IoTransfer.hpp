/**
 * @file IoTransfer.hpp
 * @brief 冷移交期间的未消费读取状态及终态交付顺序。
 */
#pragma once

#include <Prism/Infra/Error.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Transport
{
    /** @brief 临时冷移交中终态与本层最后一段预读的交付顺序。 */
    enum class TransferTerminalDelivery : std::uint8_t
    {
        /** @brief 与最后一批预读字节同时交付终态。 */
        WithLastPrefix,
        /** @brief 在全部预读字节之后交付终态。 */
        AfterPrefix
    };

    /**
     * @brief 原域独占预约期间对本层未消费读取状态的借用快照。
     * @details 不取得 I/O 或资源关闭权。
     * @note 取消、半关闭和最终关闭仍由原 owner 负责。
     */
    struct TransferReadState final
    {
        /** @brief 未消费的预读字节；只借用至同步检查或复制结束，不得跨 co_await。 */
        std::span<const std::byte> Prefix{};
        /** @brief 保留领域码及原生错误的读取终态。 */
        Fault::Failure Terminal{};
        /** @brief 预读字节与读取终态的交付顺序。 */
        TransferTerminalDelivery Delivery{TransferTerminalDelivery::WithLastPrefix};
    };
} // namespace Prism::Transport
