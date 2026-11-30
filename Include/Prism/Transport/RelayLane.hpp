/** @file RelayLane.hpp @brief 两个有序字节流之间的双向连接泵。 */
#pragma once

#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/IByteStream.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>

namespace Prism::Transport
{
    /**
     * @brief 由 relay 独占两端；池由 worker 借出并须存活至 Run 完成。
     * @details 调用者移交同一 Lifetime 的两方向 guard，先前握手 I/O 必须已经真实退栈；
     *          Lane 拥有 guard 和 drain，其他 Lifetime 持有者只能在同一 worker 查询或取消。
     */
    struct RelayLaneInput final
    {
        static constexpr std::size_t MaxBufferSize = 16U * BufferPool::BlockSize;

        std::unique_ptr<IByteStream> First;
        std::unique_ptr<IByteStream> Second;
        BufferPool* Buffers{nullptr};
        std::shared_ptr<ConnectionLifetime> Lifetime;
        std::optional<ConnectionLifetime::Directions> Directions;
        std::size_t BufferSize{BufferPool::BlockSize};
        Prism::Foundation::TrafficObservation Observation{};
        std::function<void(std::size_t)> FirstTransfer;
        std::chrono::milliseconds IdleTimeout{0};
    };

    /** @brief 两方向真实写出量及各自失败；正常 EOF 不作为失败。 */
    struct RelayLaneResult final
    {
        Prism::Fault::Failure Failure{};
        std::array<std::size_t, 2> Total{};
        std::array<Prism::Fault::Failure, 2> DirectionFailure{};
    };

    /**
     * @brief 一个连接的两个方向各运行一个泵，顺序读源并写目标。
     * @details Run 按值接管两端与唯一连接生命周期；连接与池必须属于调用 coroutine 所在的同一 worker executor。
     *          每方向持有一次 IoGuard 和有界租约至泵退出，调用者取消经连接取消源传递；
     *          BufferSize 取值为 2 至 1 MiB，约束每次读取的总长度；不超过 16 KiB 使用 Small
     *          租约，其余使用 Block 租约，TCP 活跃方向按上限预约连续块并批量读取。
     *          基础块只在任一方向首次可读后预约；备用块按方向延迟预约并始终为共享池保留一个完整块，
     *          池不足时缩短该方向单次读写上限。
     *          关闭路径等待真实 I/O 和两个泵退出后才销毁流。EOF 仅向目标传播写半关闭，
     *          反向仍可读取；其他失败保留 Code 与 Native，并取消两个方向。
     *          TrafficObservation 只观察实际写出字节；FirstTransfer 每方向只通知一次。
     *          正值 IdleTimeout 从最近成功写出起计时，到期后取消并排空两个方向。
     */
    class RelayLane final
    {
    public:
        [[nodiscard]] static auto Run(RelayLaneInput Input) -> Net::awaitable<RelayLaneResult>;
    };
} // namespace Prism::Transport
