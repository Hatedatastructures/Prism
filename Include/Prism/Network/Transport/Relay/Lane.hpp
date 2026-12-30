/**
 * @file Lane.hpp
 * @brief 两个有序字节流之间的双向连接泵。
 */
#pragma once

#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>

namespace Prism::Transport
{
    /**
     * @brief 双向中继所需的端点、预约和共享资源。
     * @details 调用前握手 I/O 须已真实退出。
     * @note 两方向预约须属于同一生命周期；缓冲池须保持有效至相关活动退休。
     */
    struct RelayLaneInput final
    {
        /** @brief 单次读取允许的最大缓冲长度，单位为字节。 */
        static constexpr std::size_t MaxBufferSize = 16U * BufferPool::BlockSize;

        /** @brief 移交给中继的第一端字节流。 */
        std::unique_ptr<ByteStream> First;
        /** @brief 移交给中继的第二端字节流。 */
        std::unique_ptr<ByteStream> Second;
        /** @brief 借用的 worker 缓冲池。 */
        BufferPool* Buffers{nullptr};
        /** @brief 两个方向共用的连接生命周期。 */
        std::shared_ptr<ConnLifetime> Lifetime;
        /** @brief 随运行移交的两个方向预约。 */
        std::optional<ConnLifetime::Directions> Directions;
        /** @brief 单次读取长度上限，单位为字节。 */
        std::size_t BufferSize{BufferPool::BlockSize};
        /** @brief 观察实际转发流量的服务。 */
        Prism::Foundation::TrafficObservation Observation{};
        /** @brief 每方向首次成功写入时调用；0 表示第一端到第二端，1 表示反向；回调不得抛异常。 */
        std::function<void(std::size_t)> FirstTransfer;
        /** @brief 最近成功写入后的空闲期限；从运行开始计时，非正值不启用。 */
        std::chrono::milliseconds IdleTimeout{0};
    };

    /** @brief 两方向真实写出量及各自失败；正常 EOF 不作为失败。 */
    struct RelayLaneResult final
    {
        /** @brief 中继记录的整体失败。 */
        Prism::Fault::Failure Failure{};
        /** @brief 每个方向实际写出的累计字节数。 */
        std::array<std::size_t, 2> Total{};
        /** @brief 每个方向记录的首个失败。 */
        std::array<Prism::Fault::Failure, 2> DirectionFailure{};
    };

    /**
     * @brief 为连接的两个方向分别运行有界读写泵。
     * @details EOF 只向目标传播写半关闭；同次读取的字节先写出。
     * @note 其他失败会请求取消两个方向；资源退休仍须由各自 owner 核验。
     */
    class RelayLane final
    {
    public:
        /**
         * @brief 接管两端并运行双向中继。
         * @param Input 按值移交端点与方向预约；借用的池须保持有效至相关活动退休。
         * @return 等待运行和排空尝试，返回各方向写入量及失败原因。
         * @details 两端和生命周期须属于当前执行域。
         * @note 读取上限须在 2 字节至 MaxBufferSize 之间；超时从最近成功写入起计算。
         */
        [[nodiscard]] static auto Run(RelayLaneInput Input)
            -> Net::awaitable<RelayLaneResult>;
    };
} // namespace Prism::Transport
