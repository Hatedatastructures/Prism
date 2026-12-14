/**
 * @file Admin.hpp
 * @brief 运行概览、代理入口、用户组和追踪查询的 owning JSON 数据模型。
 */
#pragma once

#include <Prism/Application/Admin/Metrics.hpp>
#include <Prism/Application/Admin/Model/QueryPage.hpp>
#include <Prism/Application/Admin/Model/Readings.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace Prism::Operations
{

    /** @brief 管理接口使用的延迟统计快照。 */
    struct LatencySummary final
    {
        /** @brief 统计项名称。 */
        std::string Name;
        /** @brief 统计数据是否可用。 */
        bool Available{false};
        /** @brief 样本数量。 */
        std::uint64_t SampleCount{0};
        /** @brief 第 50 百分位延迟，单位为毫秒；未提供时为空。 */
        std::optional<std::uint64_t> P50Milliseconds{};
        /** @brief 第 95 百分位延迟，单位为毫秒；未提供时为空。 */
        std::optional<std::uint64_t> P95Milliseconds{};
        /** @brief 第 99 百分位延迟，单位为毫秒；未提供时为空。 */
        std::optional<std::uint64_t> P99Milliseconds{};
        /** @brief 最大延迟，单位为毫秒；未提供时为空。 */
        std::optional<std::uint64_t> MaximumMilliseconds{};
        /** @brief 关联的 worker 标识；未提供时为空。 */
        std::optional<Prism::WorkerId> Worker{};
        /** @brief 关联协议名称。 */
        std::string Protocol{};
    };

    /** @brief 内存分配统计快照。 */
    struct MemoryAllocationSnapshot final
    {
        /** @brief 分配统计是否可用。 */
        bool Available{false};
        /** @brief 当前分配量，单位为字节。 */
        std::uint64_t CurrentBytes{0};
        /** @brief 分配量峰值，单位为字节。 */
        std::uint64_t PeakBytes{0};
        /** @brief 分配次数。 */
        std::uint64_t AllocationCount{0};
        /** @brief 释放次数。 */
        std::uint64_t ReleaseCount{0};
        /** @brief 统计覆盖范围说明。 */
        std::string Coverage{};
    };

    /** @brief 内存池用量统计快照。 */
    struct MemoryPoolSnapshot final
    {
        /** @brief 内存池统计是否可用。 */
        bool Available{false};
        /** @brief 已用容量，单位为字节。 */
        std::uint64_t UsedBytes{0};
        /** @brief 池容量，单位为字节。 */
        std::uint64_t CapacityBytes{0};
        /** @brief 当前可用块数。 */
        std::uint64_t AvailableBlocks{0};
        /** @brief 每块大小，单位为字节。 */
        std::uint64_t BlockSize{0};
        /** @brief 已用容量峰值，单位为字节。 */
        std::uint64_t PeakUsedBytes{0};
        /** @brief 分配次数。 */
        std::uint64_t AllocationCount{0};
        /** @brief 释放次数。 */
        std::uint64_t ReleaseCount{0};
    };

    /** @brief 单个 worker 的内存分配快照。 */
    struct WorkerMemorySnapshot final
    {
        /** @brief worker 标识。 */
        Prism::WorkerId Id{};
        /** @brief 该 worker 的分配统计。 */
        MemoryAllocationSnapshot Allocations{};
    };

    /** @brief 进程与 worker 的内存统计快照。 */
    struct MemorySnapshot final
    {
        /** @brief 进程内存用量是否可用。 */
        bool ProcessAvailable{false};
        /** @brief 进程常驻内存，单位为字节。 */
        std::uint64_t ResidentBytes{0};
        /** @brief 进程常驻内存峰值，单位为字节。 */
        std::uint64_t PeakResidentBytes{0};
        /** @brief 进程内存池统计。 */
        MemoryPoolSnapshot ProcessPool{};
        /** @brief 进程分配统计。 */
        MemoryAllocationSnapshot ProcessAllocations{};
        /** @brief 各 worker 的分配统计。 */
        std::vector<WorkerMemorySnapshot> WorkerAllocations{};
    };

    /** @brief 已配置入口及其运行状态的快照。 */
    struct IngressSnapshot final
    {
        /** @brief 入口标识。 */
        std::string Id;
        /** @brief 入口传输类型名称。 */
        std::string Transport;
        /** @brief 配置中的监听地址。 */
        std::string ConfiguredAddress;
        /** @brief 实际绑定地址；未提供时为空。 */
        std::optional<std::string> BoundAddress{};
        /** @brief 入口是否已就绪。 */
        bool Ready{false};
        /** @brief 入口配置的协议名称。 */
        std::vector<std::string> Protocols{};
        /** @brief 入口配置的承载名称。 */
        std::vector<std::string> Carriers{};
        /** @brief 活动连接数；未提供时为空。 */
        std::optional<std::uint64_t> ActiveConnections{};
    };

    /** @brief 协议绑定和运行统计的快照。 */
    struct ProtocolSnapshot final
    {
        /** @brief 协议标识。 */
        std::string Id;
        /** @brief 协议名称。 */
        std::string Name;
        /** @brief 配置的绑定数量。 */
        std::uint64_t ConfiguredBindings{0};
        /** @brief 活动会话数量；未提供时为空。 */
        std::optional<std::uint64_t> ActiveSessions{};
        /** @brief 流量统计；未提供时为空。 */
        std::optional<Prism::Statistics::TrafficValue> Traffic{};
        /** @brief 延迟统计；未提供时为空。 */
        std::optional<LatencySummary> Latency{};
        /** @brief 统计覆盖范围说明。 */
        std::string Coverage;
    };

    /** @brief 用户组配置和活动统计的快照。 */
    struct GroupSnapshot final
    {
        /** @brief 用户组标识。 */
        std::string Id;
        /** @brief 用户组名称。 */
        std::string Name;
        /** @brief 已配置账户数量。 */
        std::uint64_t ConfiguredAccounts{0};
        /** @brief 有活动会话的账户数量。 */
        std::uint64_t ActiveAccounts{0};
        /** @brief 活动会话数量；未提供时为空。 */
        std::optional<std::uint64_t> ActiveSessions{};
        /** @brief 流量统计；未提供时为空。 */
        std::optional<Prism::Statistics::TrafficValue> Traffic{};
    };

    /** @brief 管理操作及其关联身份的快照。 */
    struct OperationSnapshot final
    {
        /** @brief 操作标识。 */
        std::uint64_t Id{0};
        /** @brief 命令名称。 */
        std::string Command;
        /** @brief 操作状态名称。 */
        std::string Status;
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 操作受理时间戳；未提供时为空。 */
        std::optional<std::uint64_t> AcceptedAt{};
        /** @brief 操作状态更新时间戳；未提供时为空。 */
        std::optional<std::uint64_t> UpdatedAt{};
        /** @brief 操作消息。 */
        std::string Message;
        /** @brief 关联进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 关联代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 关联 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 关联账户标识。 */
        Prism::AccountId Account{};
        /** @brief 关联会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联流标识。 */
        Prism::StreamId Stream{};
        /** @brief 关联任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief 会话追踪记录及其关联身份的快照。 */
    struct TraceSpanSnapshot final
    {
        /** @brief 追踪 span 标识。 */
        std::string SpanId;
        /** @brief 父 span 标识；未提供时为空。 */
        std::optional<std::string> ParentSpanId{};
        /** @brief 追踪记录序号。 */
        std::uint64_t Sequence{0};
        /** @brief 追踪项名称。 */
        std::string Name;
        /** @brief 开始时间，单位为 Unix 时间纳秒。 */
        std::uint64_t StartTimeUnixNanoseconds{0};
        /** @brief 持续时间，单位为毫秒；未提供时为空。 */
        std::optional<std::uint64_t> DurationMilliseconds{};
        /** @brief 追踪项状态名称。 */
        std::string Status;
        /** @brief 关联进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 关联代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 关联会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联 worker 标识；未提供时为空。 */
        std::optional<Prism::WorkerId> Worker{};
        /** @brief 关联账户标识。 */
        Prism::AccountId Account{};
        /** @brief 关联任务标识。 */
        Prism::TaskId Task{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 关联流标识。 */
        Prism::StreamId Stream{};
        /** @brief 追踪阶段名称。 */
        std::string Stage;
        /** @brief 追踪结果名称。 */
        std::string Outcome;
        /** @brief 失败代码；未提供时为空。 */
        std::optional<std::int32_t> FailureCode{};
        /** @brief 已耗时长，单位为纳秒。 */
        std::uint64_t ElapsedNanoseconds{0};
    };

    /** @brief 指定 worker 的追踪读取位置。 */
    struct TraceCursorSnapshot final
    {
        /** @brief worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 追踪记录序号。 */
        std::uint64_t Sequence{0};
    };

    /** @brief 单个 worker 的追踪记录丢失统计。 */
    struct TraceLossSnapshot final
    {
        /** @brief worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 被覆盖的记录数量。 */
        std::uint64_t Overwritten{0};
        /** @brief 自游标以来丢失的记录数量。 */
        std::uint64_t LostSinceCursor{0};
        /** @brief 因并发读取而跳过的记录数量。 */
        std::uint64_t ConcurrentReadSkips{0};
    };

    /** @brief 会话追踪查询的一页结果。 */
    struct TracePageSnapshot final
    {
        /** @brief 本页追踪记录。 */
        std::vector<TraceSpanSnapshot> Items;
        /** @brief 各 worker 的读取位置。 */
        std::vector<TraceCursorSnapshot> Cursors;
        /** @brief 各 worker 的追踪丢失统计。 */
        std::vector<TraceLossSnapshot> Loss;
        /** @brief 是否还有后续记录。 */
        bool HasMore{false};
        /** @brief 后续查询使用的游标文本。 */
        std::string NextCursor;
    };

    /** @brief 进程运行、流量、延迟及内存的概览快照。 */
    struct OverviewSnapshot final
    {
        /** @brief 进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 当前代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 运行阶段名称。 */
        std::string Phase;
        /** @brief 采样时间戳。 */
        std::uint64_t SampledAt{0};
        /** @brief 健康状态快照。 */
        Prism::Statistics::HealthSnapshot Health{};
        /** @brief 已配置账户数量。 */
        std::uint64_t ConfiguredAccounts{0};
        /** @brief 活动账户数量。 */
        std::uint64_t ActiveAccounts{0};
        /** @brief 未分组账户数量。 */
        std::uint64_t UngroupedAccounts{0};
        /** @brief TCP 会话数量。 */
        std::uint64_t TcpSessions{0};
        /** @brief UDP 连接数量；未提供时为空。 */
        std::optional<std::uint64_t> UdpConnections{};
        /** @brief QUIC 连接数量；未提供时为空。 */
        std::optional<std::uint64_t> QuicConnections{};
        /** @brief worker 总数。 */
        std::uint64_t WorkersTotal{0};
        /** @brief 正在接收入站的 worker 数量。 */
        std::uint64_t WorkersAccepting{0};
        /** @brief 流量统计；未提供时为空。 */
        std::optional<Prism::Statistics::TrafficValue> Traffic{};
        /** @brief 上传速率，单位为字节每秒；未提供时为空。 */
        std::optional<std::uint64_t> UploadBytesPerSecond{};
        /** @brief 下载速率，单位为字节每秒；未提供时为空。 */
        std::optional<std::uint64_t> DownloadBytesPerSecond{};
        /** @brief 速率采样间隔，单位为毫秒。 */
        std::uint64_t SampleIntervalMilliseconds{0};
        /** @brief 识别与准入延迟统计。 */
        LatencySummary RecognitionAdmission{};
        /** @brief 各阶段延迟统计。 */
        std::vector<LatencySummary> LatencyStages{};
        /** @brief 内存统计。 */
        MemorySnapshot Memory{};
        /** @brief 已受理的观测数量。 */
        std::uint64_t AcceptedObservations{0};
        /** @brief 已消费的观测数量。 */
        std::uint64_t ConsumedObservations{0};
        /** @brief 已丢弃的观测数量。 */
        std::uint64_t DroppedObservations{0};
        /** @brief 聚合失败次数。 */
        std::uint64_t AggregationFailures{0};
        /** @brief 历史流量样本。 */
        std::vector<Prism::Statistics::TrafficSample> History{};
        /** @brief 各协议统计快照。 */
        std::vector<ProtocolSnapshot> Protocols{};
    };

    /** @brief 查询运行概览。 */
    struct OverviewRead final
    {
    };

    /** @brief 分页查询入口快照。 */
    struct IngressesRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
    };

    /** @brief 分页查询用户组快照。 */
    struct GroupsRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
    };

    /** @brief 分页查询协议快照。 */
    struct ProtocolsRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
    };

    /** @brief 分页查询管理操作快照。 */
    struct OperationsRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
    };

    /** @brief 分页查询指定进程和会话的追踪记录。 */
    struct SessionTraceRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 会话标识。 */
        Prism::SessionId Session{};
        /** @brief 各 worker 的追踪读取位置。 */
        std::vector<TraceCursorSnapshot> Cursors;
    };

    /** @brief 按条件分页查询事件。 */
    struct EventsRead final
    {
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 是否包含事件详情。 */
        bool IncludeDetails{true};
        /** @brief 进程筛选条件；为空时不按进程筛选。 */
        std::optional<Prism::ProcessId> Process{};
        /** @brief worker 筛选条件；为空时不按 worker 筛选。 */
        std::optional<Prism::WorkerId> Worker{};
        /** @brief 账户筛选条件；为空时不按账户筛选。 */
        std::optional<Prism::AccountId> Account{};
        /** @brief 会话筛选条件；为空时不按会话筛选。 */
        std::optional<Prism::SessionId> Session{};
        /** @brief 严重程度筛选条件；为空时不按严重程度筛选。 */
        std::optional<Prism::Statistics::EventSeverity> Severity{};
    };

    /** @brief 管理接口支持的查询类型。 */
    using ManagementQueryValue = std::variant<OverviewRead, IngressesRead, GroupsRead, ProtocolsRead,
        OperationsRead, SessionTraceRead, EventsRead, HistoryRead, UsageRead, SearchRead>;

    /** @brief 管理查询及其关联请求标识。 */
    struct ManagementQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 具体查询内容。 */
        ManagementQueryValue Value{};
    };

    /** @brief 管理查询可能返回的快照或分页结果。 */
    using ManagementPayload = std::variant<OverviewSnapshot, Page<IngressSnapshot>, Page<GroupSnapshot>,
        Page<ProtocolSnapshot>, Page<OperationSnapshot>, TracePageSnapshot, HistoryWindows, UsageView, SearchResults>;

} // namespace Prism::Operations
