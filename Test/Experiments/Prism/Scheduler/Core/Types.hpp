/**
 * @file Types.hpp
 * @brief 提供实验调度器使用的值类型。
 * @details 调度状态由所属 worker 串行访问。
 * @note 这些值类型不持有 executor、锁或回调。
 */
#pragma once

#include <Prism/Foundation/Identifier/Id.hpp>

#include <cstddef>
#include <cstdint>

namespace Prism::Experiments::Scheduler
{

    /** @brief 调度请求的处理结果。 */
    enum class ResultStatus : std::uint8_t
    {
        /** @brief 请求已接纳。 */
        Accepted,
        /** @brief 已更新现有请求。 */
        Updated,
        /** @brief 已返回可服务的请求。 */
        Ready,
        /** @brief 当前没有可服务的请求。 */
        Empty,
        /** @brief 队列或相关容量已满。 */
        QueueFull,
        /** @brief 请求与现有状态重复。 */
        Duplicate,
        /** @brief 请求已取消。 */
        Cancelled,
        /** @brief 请求受到限速阻塞。 */
        RateBlocked,
        /** @brief 请求已完成。 */
        Completed,
        /** @brief 未找到请求。 */
        NotFound,
        /** @brief 请求的 worker 与调度器不匹配。 */
        WorkerMismatch,
        /** @brief 请求缺少有效的调度信息。 */
        InvalidRequest,
    };

    /** @brief 调度结果状态的简写。 */
    using Status = ResultStatus;

    /** @brief PrioSched 的四档服务带。 */
    enum class PriorityBand : std::uint8_t
    {
        /** @brief 控制流量服务带。 */
        Control,
        /** @brief 交互流量服务带。 */
        Interactive,
        /** @brief 批量流量服务带。 */
        Bulk,
        /** @brief 后台流量服务带。 */
        Background,
    };

    /**
     * @brief 保存 worker 的调度容量和服务参数。
     * @note 零值的具体含义取决于各调度参数。
     */
    struct Budget final
    {
        /** @brief 此预算所属的 worker。 */
        Prism::WorkerId WorkerId{};
        /** @brief 请求队列容量上限。 */
        std::size_t MaxQueueSize{256};
        /** @brief 可登记账户数上限。 */
        std::size_t MaxAccounts{64};
        /** @brief 每个账户可登记的流数上限。 */
        std::size_t MaxStreamsPerAccount{256};
        /** @brief 账户调度配额的字节单位。 */
        std::uint32_t AccountQuantumBytes{0};
        /** @brief 请求未指定配额时使用的默认字节单位。 */
        std::uint32_t QuantumBytes{0};
        /** @brief 调度器的突发服务字节上限。 */
        std::uint32_t MaxBurstBytes{0};
        /** @brief 默认连续服务轮数上限。 */
        std::uint32_t MaxConsecutiveTurns{1};
        /** @brief 优先级老化间隔；零表示禁用老化。 */
        std::uint64_t AgingInterval{0};
        /** @brief 等待达到该阈值后提升服务带；零表示不启用。 */
        std::uint64_t StarvationDeadline{0};
        /** @brief 计算单次服务额度时使用的最小字节数。 */
        std::uint32_t MinimumServiceBytes{1};
    };

    /**
     * @brief 表示提交给调度器的账户流请求。
     * @details 服务时扣减内部记录的剩余字节数。
     * @note 调用方可通过 Requeue 提交服务结果，继续同一请求。
     */
    struct Request final
    {
        /** @brief 请求身份。 */
        Prism::RequestId RequestId{};
        /** @brief 请求所属账户。 */
        Prism::AccountId AccountId{};
        /** @brief 请求所属流。 */
        Prism::StreamId StreamId{};
        /** @brief 请求所属 worker。 */
        Prism::WorkerId WorkerId{};
        /** @brief 请求服务的字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 尚需服务的字节数。 */
        std::uint64_t RemainingBytes{0};
        /** @brief 公平调度时的权重。 */
        std::uint32_t Weight{1};
        /** @brief 请求指定的配额字节单位。 */
        std::uint32_t QuantumBytes{0};
        /** @brief 请求指定的突发服务字节上限。 */
        std::uint32_t MaxBurstBytes{0};
        /** @brief 请求指定的连续服务轮数上限。 */
        std::uint32_t MaxConsecutiveTurns{0};
        /** @brief 请求所属的优先级服务带。 */
        PriorityBand Priority{PriorityBand::Bulk};
        /** @brief 请求入队时间。 */
        std::uint64_t EnqueuedAt{0};
        /** @brief 请求指定的饥饿截止时间。 */
        std::uint64_t StarvationDeadline{0};
        /** @brief 请求是否受到限速阻塞。 */
        bool RateBlocked{false};
        /** @brief 请求是否已取消。 */
        bool Cancelled{false};
    };

    /**
     * @brief 保存调度结果及后续回收所需的请求状态。
     * @details 可将结果交给 Requeue 更新请求。
     * @note 调用方可在回收前设置限速或取消标志。
     */
    struct Result final
    {
        /** @brief 本次调度操作的状态。 */
        ResultStatus Status{ResultStatus::Empty};
        /** @brief 关联的请求身份。 */
        Prism::RequestId RequestId{};
        /** @brief 关联的账户身份。 */
        Prism::AccountId AccountId{};
        /** @brief 关联的流身份。 */
        Prism::StreamId StreamId{};
        /** @brief 关联的 worker 身份。 */
        Prism::WorkerId WorkerId{};
        /** @brief 请求的优先级服务带。 */
        PriorityBand Priority{PriorityBand::Bulk};
        /** @brief 本轮分配的服务字节数。 */
        std::uint64_t GrantedBytes{0};
        /** @brief 本轮服务后剩余的字节数。 */
        std::uint64_t RemainingBytes{0};
        /** @brief 请求是否受到限速阻塞。 */
        bool RateBlocked{false};
        /** @brief 请求是否已取消。 */
        bool Cancelled{false};
    };

} // namespace Prism::Experiments::Scheduler
