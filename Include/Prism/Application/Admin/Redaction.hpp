/**
 * @file Redaction.hpp
 * @brief Operations API 的值快照脱敏。
 */

#pragma once

#include <Prism/Application/Admin/Metrics.hpp>
#include <Prism/Application/Admin/Model/Scope.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <string>
#include <string_view>

namespace Prism::Operations
{

    /**
     * @brief 按固定字段名规则脱敏文本。
     * @param Detail 同步借用的输入文本。
     * @return 按规则替换已识别敏感字段后的自有文本；不能识别任意格式的秘密。
     */
    [[nodiscard]] auto Redact(std::string_view Detail)
        -> std::string;

    /**
     * @brief 脱敏事件快照的 Detail 字段。
     * @param EventValue 同步借用的事件快照。
     * @return 处理后的事件副本，其他字段保持原值。
     */
    [[nodiscard]] auto Redact(const EventSnapshot& EventValue)
        -> EventSnapshot;

    /**
     * @brief 逐条脱敏事件页中的事件。
     * @param PageValue 同步借用的事件页。
     * @return 条目已处理的页面副本，分页信息保持原值。
     */
    [[nodiscard]] auto Redact(const Prism::Statistics::EventPage& PageValue)
        -> Prism::Statistics::EventPage;

    /**
     * @brief 复制健康快照；此重载不改写字段。
     * @param Value 同步借用的输入快照。
     * @return 保持原值的快照副本。
     */
    [[nodiscard]] auto Redact(const HealthSnapshot& Value)
        -> HealthSnapshot;

    /**
     * @brief 复制配置代次快照；此重载不改写字段。
     * @param Value 同步借用的输入快照。
     * @return 保持原值的快照副本。
     */
    [[nodiscard]] auto Redact(const GenerationSnapshot& Value)
        -> GenerationSnapshot;

    /**
     * @brief 复制进程快照；此重载不改写字段。
     * @param Value 同步借用的输入快照。
     * @return 保持原值的快照副本。
     */
    [[nodiscard]] auto Redact(const ProcessSnapshot& Value)
        -> ProcessSnapshot;

    /**
     * @brief 复制 worker 快照；此重载不改写字段。
     * @param Value 同步借用的输入快照。
     * @return 保持原值的快照副本。
     */
    [[nodiscard]] auto Redact(const WorkerSnapshot& Value)
        -> WorkerSnapshot;

    /**
     * @brief 脱敏账户快照的 Label 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const AccountSnapshot& Value)
        -> AccountSnapshot;

    /**
     * @brief 脱敏会话快照的 Protocol 和 Target 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const SessionSnapshot& Value)
        -> SessionSnapshot;

    /**
     * @brief 脱敏流快照的 Protocol 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const StreamSnapshot& Value)
        -> StreamSnapshot;

    /**
     * @brief 复制任务快照；此重载不改写字段。
     * @param Value 同步借用的输入快照。
     * @return 保持原值的快照副本。
     */
    [[nodiscard]] auto Redact(const TaskSnapshot& Value)
        -> TaskSnapshot;

    /**
     * @brief 对泛型页面的每个条目调用对应脱敏重载。
     * @tparam Value 页内条目类型，须支持对应 Redact 重载。
     * @param PageValue 同步借用的页面。
     * @return 条目已处理的页面副本，其他分页信息保持原值。
     */
    template <typename Value>
    [[nodiscard]] auto Redact(const Page<Value>& PageValue)
        -> Page<Value>
    {
        auto Result = PageValue;
        for (auto& Item : Result.Items)
        {
            Item = Redact(Item);
        }
        return Result;
    }

    /**
     * @brief 脱敏命令结果的 Message 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const CommandResult& Value)
        -> CommandResult;

    /**
     * @brief 只含数值计数与实际历史的 metrics 快照不含凭据字段。
     * @param Value 同步借用的指标快照。
     * @return 保持原值的快照副本；此重载不额外检查字段。
     */
    [[nodiscard]] auto Redact(const MetricsSnapshot& Value)
        -> MetricsSnapshot;

    /**
     * @brief 配置响应只含 PublicConfiguration DTO，保留其非凭据 JSON 字节。
     * @param Value 同步借用的配置快照；调用方须提供公开配置。
     * @return 保持原值的快照副本；此重载不重新检查或脱敏 JSON。
     */
    [[nodiscard]] auto Redact(const ConfigurationSnapshot& Value)
        -> ConfigurationSnapshot;

    /**
     * @brief 脱敏延迟摘要的 Name 和 Protocol 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const LatencySummary& Value)
        -> LatencySummary;

    /**
     * @brief 脱敏内存分配快照的 Coverage 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const MemoryAllocationSnapshot& Value)
        -> MemoryAllocationSnapshot;

    /**
     * @brief 脱敏 worker 内存快照中的分配记录。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const WorkerMemorySnapshot& Value)
        -> WorkerMemorySnapshot;

    /**
     * @brief 脱敏进程和各 worker 的内存分配记录。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const MemorySnapshot& Value)
        -> MemorySnapshot;

    /**
     * @brief 脱敏入口标识、传输、地址及协议和承载名称。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const IngressSnapshot& Value)
        -> IngressSnapshot;

    /**
     * @brief 脱敏协议标识、名称和可选延迟摘要。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const ProtocolSnapshot& Value)
        -> ProtocolSnapshot;

    /**
     * @brief 脱敏账户组标识和名称。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const GroupSnapshot& Value)
        -> GroupSnapshot;

    /**
     * @brief 脱敏操作快照的 Command、Status 和 Message 字段。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const OperationSnapshot& Value)
        -> OperationSnapshot;

    /**
     * @brief 脱敏 trace span 的名称、状态、阶段和结果文本。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const TraceSpanSnapshot& Value)
        -> TraceSpanSnapshot;

    /**
     * @brief 脱敏 trace 页中的 span 与下一游标。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const TracePageSnapshot& Value)
        -> TracePageSnapshot;

    /**
     * @brief 脱敏概览阶段、接纳状态、延迟、内存和协议条目。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const OverviewSnapshot& Value)
        -> OverviewSnapshot;

    /**
     * @brief 按管理负载的实际类型调用对应脱敏重载。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const ManagementPayload& Value)
        -> ManagementPayload;

    /**
     * @brief 脱敏查询结果消息并按实际负载类型处理非空负载。
     * @param Value 同步借用的输入值。
     * @return 按该重载处理后的副本，不修改原值。
     */
    [[nodiscard]] auto Redact(const QueryRes& Value)
        -> QueryRes;

} // namespace Prism::Operations
