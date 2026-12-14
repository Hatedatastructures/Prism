/**
 * @file Snapshots.hpp
 * @brief 统计层资源值快照。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace Prism::Statistics
{

    /** @brief 资源的健康状态。 */
    enum class HealthStatus : std::uint8_t
    {
        /** @brief 状态未知。 */
        Unknown,
        /** @brief 资源健康。 */
        Healthy,
        /** @brief 资源部分可用。 */
        Degraded,
        /** @brief 资源不健康。 */
        Unhealthy,
        /** @brief 资源正在排空。 */
        Draining,
    };

    /**
     * @brief 进程级动态范围统计退休失败计数。
     * @details 分别记录会话、流和任务的失败。
     * @note 失败只表示统计键未退休，不改变业务关闭结果。
     */
    struct RetirementFailureSnapshot final
    {
        /** @brief 会话统计键退休失败次数。 */
        std::uint64_t Session{0};
        /** @brief 流统计键退休失败次数。 */
        std::uint64_t Stream{0};
        /** @brief 任务统计键退休失败次数。 */
        std::uint64_t Task{0};
    };

    /** @brief 单一配置代次的识别准入延迟样本与近似分布。 */
    struct RecognitionLatencySnapshot final
    {
        /** @brief 样本所属的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 直方图记录的样本数。 */
        std::uint64_t SampleCount{0};
        /** @brief 采样器写入的样本数。 */
        std::uint64_t TracerWrittenCount{0};
        /** @brief 采样器丢弃的样本数。 */
        std::uint64_t TracerDroppedCount{0};
        /** @brief 超出直方图预期范围的样本数。 */
        std::uint64_t HistogramRangeExceeded{0};
        /** @brief 近期延迟样本，单位为微秒。 */
        std::array<std::uint64_t, 8> RecentMicroseconds{};
        /** @brief 近期样本数组中的有效数量。 */
        std::size_t RecentCount{0};
        /** @brief 第 50 百分位所在桶的下界，单位为微秒；无样本时为空。 */
        std::optional<std::uint64_t> P50BucketLowerBoundMicroseconds{};
        /** @brief 第 95 百分位所在桶的下界，单位为微秒；无样本时为空。 */
        std::optional<std::uint64_t> P95BucketLowerBoundMicroseconds{};
        /** @brief 第 99 百分位所在桶的下界，单位为微秒；无样本时为空。 */
        std::optional<std::uint64_t> P99BucketLowerBoundMicroseconds{};
        /** @brief 实际观察到的最大延迟，单位为微秒；无样本时为空。 */
        std::optional<std::uint64_t> MaximumObservedMicroseconds{};
    };

    /** @brief 资源健康状态及入口就绪情况的值快照。 */
    struct HealthSnapshot final
    {
        /** @brief 资源健康状态。 */
        HealthStatus Status{HealthStatus::Unknown};
        /** @brief 检查时间，单位为 Unix 毫秒。 */
        std::uint64_t CheckedAt{0};
        /** @brief 快照所属资源的活动对象数。 */
        std::uint64_t Active{0};
        /** @brief 快照记录的错误数。 */
        std::uint64_t Errors{0};
        /** @brief 资源是否整体就绪。 */
        bool Ready{false};
        /** @brief TCP 入口是否就绪。 */
        bool TcpReady{false};
        /** @brief UDP 入口是否就绪。 */
        bool UdpReady{false};
        /** @brief QUIC 入口是否就绪。 */
        bool QuicReady{false};
        /** @brief UDP 套接字是否就绪。 */
        bool UdpSocketReady{false};
        /** @brief QUIC 套接字是否就绪。 */
        bool QuicSocketReady{false};
        /** @brief QUIC 握手是否就绪。 */
        bool QuicHandshakeReady{false};
        /** @brief QUIC 协议处理是否就绪。 */
        bool QuicProtocolReady{false};
        /** @brief 进程级统计退休失败观察计数；不参与健康状态和就绪判定。 */
        RetirementFailureSnapshot ProcessRetirementFailures{};
    };

    /** @brief 配置代次的状态快照。 */
    struct GenerationSnapshot final
    {
        /** @brief 配置代次标识。 */
        Prism::GenerationId Id{};
        /** @brief 代次创建时间值。 */
        std::uint64_t CreatedAt{0};
        /** @brief 代次是否处于活动状态。 */
        bool Active{false};
        /** @brief 代次是否正在退休。 */
        bool Retiring{false};
        /** @brief 代次的健康状态。 */
        HealthSnapshot Health{};
    };

    /** @brief 进程资源和统计的值快照。 */
    struct ProcessSnapshot final
    {
        /** @brief 进程标识。 */
        Prism::ProcessId Id{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 进程健康状态。 */
        HealthSnapshot Health{};
        /** @brief 进程流量计数。 */
        TrafficValue Traffic{};
        /** @brief 工作线程数量。 */
        std::uint64_t WorkerCount{0};
        /** @brief 账户数量。 */
        std::uint64_t AccountCount{0};
        /** @brief 会话数量。 */
        std::uint64_t SessionCount{0};
        /** @brief 丢弃的事件数量。 */
        std::uint64_t DroppedEvents{0};
    };

    /** @brief 工作线程运行状态与统计的值快照。 */
    struct WorkerSnapshot final
    {
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 工作线程标识。 */
        Prism::WorkerId Id{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 工作线程健康状态。 */
        HealthSnapshot Health{};
        /** @brief 工作线程流量计数；不可用时为空。 */
        std::optional<TrafficValue> Traffic{};
        /** @brief 工作线程是否正在运行。 */
        bool Running{false};
        /** @brief 工作线程是否接受新命令。 */
        bool Accepting{false};
        /** @brief 活动任务数。 */
        std::uint64_t ActiveTasks{0};
        /** @brief 丢弃或聚合失败的观测数。 */
        std::uint64_t DroppedEvents{0};
        /** @brief 该工作线程的统计聚合失败次数，独立于入队丢弃。 */
        std::uint64_t AggregationFailures{0};
        /** @brief 邮箱中的命令数。 */
        std::uint64_t MailboxDepth{0};
        /** @brief 邮箱可容纳的命令数。 */
        std::uint64_t MailboxCapacity{0};
        /** @brief 已开始的任务数。 */
        std::uint64_t StartedTasks{0};
        /** @brief 已完成的任务数。 */
        std::uint64_t CompletedTasks{0};
        /** @brief 已取消的任务数。 */
        std::uint64_t CancelledTasks{0};
        /** @brief 已接受的投递数。 */
        std::uint64_t DispatchAccepted{0};
        /** @brief 因邮箱已满而拒绝的投递数。 */
        std::uint64_t DispatchFull{0};
        /** @brief 因邮箱已关闭而拒绝的投递数。 */
        std::uint64_t DispatchClosed{0};
        /** @brief 因工作线程不可用而拒绝的投递数。 */
        std::uint64_t DispatchUnavailable{0};
        /** @brief 因配置代次不匹配而拒绝的投递数。 */
        std::uint64_t DispatchGenerationRejected{0};
        /** @brief 已执行的命令数。 */
        std::uint64_t CommandsExecuted{0};
        /** @brief 执行时失败的命令数。 */
        std::uint64_t CommandsFailed{0};
        /** @brief 单核 CPU 使用万分比，无连续时间读数时为空。 */
        std::optional<std::uint64_t> CpuBasisPoints;
    };

    /** @brief 公开限制的生效层级。 */
    enum class PolicyOrigin : std::uint8_t
    {
        /** @brief 未设置，使用系统默认。 */
        System,
        /** @brief 继承组配置。 */
        Group,
        /** @brief 账户显式配置，包含显式不限。 */
        Account,
    };

    /** @brief 数值上限和决定该值的策略来源。 */
    struct LimitReading final
    {
        /** @brief 生效值，空表示不限。 */
        std::optional<std::uint64_t> Value;
        /** @brief 生效层级。 */
        PolicyOrigin Origin{PolicyOrigin::System};
    };

    /** @brief 随当前代次发布的账户有效限制。 */
    struct PolicyReading final
    {
        /** @brief 根连接数上限。 */
        LimitReading Connections;
        /** @brief 子流数上限。 */
        LimitReading Streams;
        /** @brief 周期字节额度。 */
        LimitReading Traffic;
        /** @brief 每秒允许上行的字节数。 */
        LimitReading Upload;
        /** @brief 每秒允许下行的字节数。 */
        LimitReading Download;
        /** @brief 每秒准入次数上限。 */
        LimitReading Admissions;
        /** @brief 结算周期名称。 */
        std::string Cycle;
        /** @brief 周期相对 UTC 的偏移分钟数。 */
        std::int32_t OffsetMinutes{0};
        /** @brief 周期配置的来源。 */
        PolicyOrigin CycleOrigin{PolicyOrigin::System};
    };

    /** @brief 账户运行状态与统计的值快照。 */
    struct AccountSnapshot final
    {
        /** @brief 账户标识。 */
        Prism::AccountId Id{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 账户流量计数；不可用时为空。 */
        std::optional<TrafficValue> Traffic{};
        /** @brief 活动会话数。 */
        std::uint64_t ActiveSessions{0};
        /** @brief 账户显示名称。 */
        std::string Label{};
        /** @brief 所属账户组标识；未设置时为空。 */
        std::optional<std::string> GroupId{};
        /** @brief 账户准入是否已撤销。 */
        bool Revoked{false};
        /** @brief 已关联稳定账本的账户键。 */
        std::optional<std::string> AccountKey;
        /** @brief 当前子流租约数量。 */
        std::optional<std::uint64_t> ActiveStreams;
        /** @brief 最近完整采样期间每秒上行字节数。 */
        std::optional<std::uint64_t> UploadRate;
        /** @brief 最近完整采样期间每秒下行字节数。 */
        std::optional<std::uint64_t> DownloadRate;
        /** @brief 已发布的生效限制和来源。 */
        std::optional<PolicyReading> Policy;
    };

    /** @brief 会话运行状态与统计的值快照。 */
    struct SessionSnapshot final
    {
        /** @brief 会话标识。 */
        Prism::SessionId Id{};
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 关联账户标识。 */
        Prism::AccountId Account{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 会话流量计数；不可用时为空。 */
        std::optional<TrafficValue> Traffic{};
        /** @brief 会话开始时间，单位为 Unix 毫秒。 */
        std::uint64_t StartedAt{0};
        /** @brief 会话身份。 */
        std::string Identity{};
        /** @brief 会话来源地址。 */
        std::string SourceAddress{};
        /** @brief 会话的传输类型。 */
        std::string Transport{"tcp"};
        /** @brief 会话使用的协议。 */
        std::string Protocol{};
        /** @brief 会话的目标信息。 */
        std::string Target{};
        /** @brief 会话是否处于活动状态。 */
        bool Active{false};
        /** @brief 会话是否正在排空。 */
        bool Draining{false};
        /** @brief 活动任务数；不可用时为空。 */
        std::optional<std::uint64_t> ActiveTasks{};
        /** @brief 当前会话是否可列出子流，空表示控制器已不可见。 */
        std::optional<bool> StreamsAvailable{};
    };

    /** @brief 会话中一个流的状态与统计快照。 */
    struct StreamSnapshot final
    {
        /** @brief 流标识。 */
        Prism::StreamId Id{};
        /** @brief 关联的任务标识。 */
        Prism::TaskId Task{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 所属会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联账户标识。 */
        Prism::AccountId Account{};
        /** @brief 所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 流量计数；不可用时为空。 */
        std::optional<TrafficValue> Traffic{};
        /** @brief 流使用的协议。 */
        std::string Protocol{};
        /** @brief 流是否处于活动状态。 */
        bool Active{false};
    };

    /** @brief 任务快照中的运行状态。 */
    enum class TaskStatus : std::uint8_t
    {
        /** @brief 等待开始。 */
        Pending,
        /** @brief 正在运行。 */
        Running,
        /** @brief 已成功完成。 */
        Succeeded,
        /** @brief 已失败。 */
        Failed,
        /** @brief 已取消。 */
        Canceled,
        /** @brief 已隔离。 */
        Quarantined,
    };

    /** @brief 任务身份、状态和失败事实的值快照。 */
    struct TaskSnapshot final
    {
        /** @brief 任务标识。 */
        Prism::TaskId Id{};
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 关联会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联流标识。 */
        Prism::StreamId Stream{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 任务状态。 */
        TaskStatus Status{TaskStatus::Pending};
        /** @brief 开始时间，单位为 Unix 毫秒。 */
        std::uint64_t StartedAt{0};
        /** @brief 完成时间，单位为 Unix 毫秒。 */
        std::uint64_t CompletedAt{0};
        /** @brief 是否已请求取消。 */
        bool CancelRequested{false};
        /** @brief 当前是否可请求取消。 */
        bool Cancellable{false};
        /** @brief 任务排空是否受阻。 */
        bool DrainBlocked{false};
        /** @brief 任务结果中的失败事实。 */
        Prism::Fault::Failure Failure{};
        /** @brief 排空受阻时记录的失败事实。 */
        Prism::Fault::Failure DrainFailure{};
    };

} // namespace Prism::Statistics
