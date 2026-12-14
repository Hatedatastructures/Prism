/**
 * @file Types.hpp
 * @brief Prism 统计 API 的数值键、指标和详细事件值类型。
 */

#pragma once

#include <Prism/Infra/Support/EntityId.hpp>

#include <cstdint>
#include <string>

namespace Prism::Statistics
{

    /** @brief 统计范围内的数值标识。 */
    using NumericId = std::uint64_t;

    /**
     * @brief 统计值的归属范围。
     * @details Worker 表示逻辑工作线程。
     */
    enum class Scope : std::uint8_t
    {
        /** @brief 进程。 */
        Process,
        /** @brief 工作线程。 */
        Worker,
        /** @brief 账户。 */
        Account,
        /** @brief 协议类型。 */
        Protocol,
        /** @brief 会话。 */
        Session,
        /** @brief 流。 */
        Stream,
        /** @brief 任务。 */
        Task,
        /** @brief 协议实例。 */
        ProtocolInstance,
    };

    /** @brief 计数表中的指标类别。 */
    enum class Metric : std::uint32_t
    {
        /** @brief 上行字节数。 */
        UpBytes = 1,
        /** @brief 下行字节数。 */
        DownBytes = 2,
        /** @brief 事件数。 */
        Events = 3,
        /** @brief 错误数。 */
        Errors = 4,
        /** @brief 活动数量。 */
        Active = 5,
        /** @brief 已开始的数量。 */
        Started = 6,
        /** @brief 已完成的数量。 */
        Completed = 7,
        /** @brief 已取消的数量。 */
        Canceled = 8,
    };

    /** @brief 唯一标识一个统计范围及其指标。 */
    struct CounterKey final
    {
        /** @brief 统计范围类别。 */
        Scope ScopeValue{Scope::Process};
        /** @brief 范围内的数值标识；Worker 使用 Prism::WorkerId::Value()。 */
        NumericId Id{0};
        /** @brief 指标类别。 */
        Metric MetricValue{Metric::Events};
        /** @brief 流所属的父会话；其他范围为空。 */
        Prism::SessionId ParentSession{};
        /** @brief 协议实例数值标识所属的配置代次；其他范围为空。 */
        Prism::GenerationId Generation{};

        /**
         * @brief 比较两个计数键。
         * @param 1 左侧计数键。
         * @param 2 右侧计数键。
         * @return 全部字段相同时返回 true，否则返回 false。
         */
        friend constexpr auto operator==(const CounterKey&, const CounterKey&) noexcept -> bool = default;
    };

    /** @brief 一个计数键及其数值。 */
    struct CounterEntry final
    {
        /** @brief 计数键。 */
        CounterKey Key{};
        /** @brief 与键对应的数值。 */
        std::uint64_t Value{0};
    };

    /** @brief 流量字节和事件计数的值快照。 */
    struct TrafficValue final
    {
        /** @brief 上行字节数。 */
        std::uint64_t UpBytes{0};
        /** @brief 下行字节数。 */
        std::uint64_t DownBytes{0};
        /** @brief 事件数。 */
        std::uint64_t Events{0};
        /** @brief 错误数。 */
        std::uint64_t Errors{0};

        /**
         * @brief 将另一组计数逐项累加到当前值。
         * @param Other 待累加的计数。
         * @return 当前值的引用。
         * @note 不检查溢出，按无符号整数规则运算。
         */
        auto operator+=(const TrafficValue& Other) noexcept -> TrafficValue&
        {
            UpBytes += Other.UpBytes;
            DownBytes += Other.DownBytes;
            Events += Other.Events;
            Errors += Other.Errors;
            return *this;
        }

        /**
         * @brief 逐项相加两组计数。
         * @param Left 按值接收的左侧计数。
         * @param Right 右侧计数。
         * @return 相加后的计数值。
         * @note 不检查溢出，按无符号整数规则运算。
         */
        friend auto operator+(TrafficValue Left, const TrafficValue& Right) noexcept
            -> TrafficValue
        {
            Left += Right;
            return Left;
        }
    };

    /** @brief 详细事件的类别。 */
    enum class EventKind : std::uint8_t
    {
        /** @brief 数据事件。 */
        Data,
        /** @brief 开始事件。 */
        Started,
        /** @brief 失败事件。 */
        Failed,
        /** @brief 会话关闭。 */
        SessionClosed,
        /** @brief 流关闭。 */
        StreamClosed,
        /** @brief 任务完成。 */
        TaskCompleted,
        /** @brief 任务取消。 */
        TaskCanceled,
        /** @brief 工作线程排空。 */
        WorkerDrained,
        /** @brief 配置代次发布或重载。 */
        GenerationReloaded,
        /** @brief 管理操作已受理。 */
        OperationAccepted,
        /** @brief 管理操作已完成。 */
        OperationCompleted,
        /** @brief 管理操作失败。 */
        OperationFailed,
    };

    /** @brief 详细事件的严重程度。 */
    enum class EventSeverity : std::uint8_t
    {
        /** @brief 调试信息。 */
        Debug,
        /** @brief 普通信息。 */
        Info,
        /** @brief 警告。 */
        Warning,
        /** @brief 错误。 */
        Error,
    };

    /** @brief 同一进程范围内的异步管理操作类型。 */
    enum class ProcessAction : std::uint8_t
    {
        /** @brief 非进程操作或未记录具体动作。 */
        None,
        /** @brief 仅校验配置。 */
        Validate,
        /** @brief 仅发布运行配置。 */
        Apply,
        /** @brief 发布配置并持久化。 */
        Persist,
        /** @brief 排空并退出进程。 */
        Drain,
    };

    /**
     * @brief 只包含值和数值 ID 的详细事件。
     */
    struct DetailedEvent final
    {
        /** @brief 事件环分配的序号。 */
        std::uint64_t Sequence{0};
        /** @brief 事件时间，单位为 Unix 毫秒。 */
        std::uint64_t Timestamp{0};
        /** @brief 关联请求的标识。 */
        Prism::RequestId Correlation{};
        /** @brief 关联的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 关联的进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 关联的逻辑工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 关联的账户标识。 */
        Prism::AccountId Account{};
        /** @brief 关联的会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联的流标识。 */
        Prism::StreamId Stream{};
        /** @brief 关联的任务标识。 */
        Prism::TaskId Task{};
        /** @brief 事件的目标范围。 */
        Scope ScopeValue{Scope::Process};
        /** @brief 事件类别。 */
        EventKind Kind{EventKind::Data};
        /** @brief 事件严重程度。 */
        EventSeverity Severity{EventSeverity::Info};
        /** @brief 是否为终态事件。 */
        bool Terminal{false};
        /** @brief 事件正文是否被截断。 */
        bool Truncated{false};
        /** @brief 进程级管理操作的动作，其他事件保持 None。 */
        ProcessAction Action{ProcessAction::None};
        /** @brief 事件正文。 */
        std::string Detail{};
        /** @brief 流或任务的父任务标识；其他事件为空。 */
        Prism::TaskId ParentTask{};
        /** @brief 管理操作标识；非管理操作事件为零。 */
        NumericId Operation{0};
    };

    /** @brief 管理面使用的详细事件值。 */
    using EventRecord = DetailedEvent;

} // namespace Prism::Statistics
