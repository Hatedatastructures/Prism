/**
 * @file Model.hpp
 * @brief 有界会话生命周期轨迹的值模型与查询合同。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Prism::Runtime
{
    /** @brief 运行时会话生命周期阶段；不包含逐字节记录。 */
    enum class SessionTraceStage : std::uint8_t
    {
        /** @brief 已接受 TCP 连接。 */
        TcpAccepted,
        /** @brief 工作线程已接受投递。 */
        WorkerDispatchAccepted,
        /** @brief 开始会话准入。 */
        SessionAdmissionStarted,
        /** @brief 会话已启动。 */
        SessionStarted,
        /** @brief 开始探测载体。 */
        CarrierProbeStarted,
        /** @brief 载体探测结束。 */
        CarrierProbeCompleted,
        /** @brief 开始识别协议。 */
        RecognitionStarted,
        /** @brief 协议识别结束。 */
        RecognitionCompleted,
        /** @brief 开始协议接入。 */
        ProtocolAcceptStarted,
        /** @brief 协议接入结束。 */
        ProtocolAcceptCompleted,
        /** @brief 已确认认证结果。 */
        AuthenticationConfirmed,
        /** @brief 开始出站解析和拨号。 */
        OutboundResolveDialStarted,
        /** @brief 出站解析和拨号结束。 */
        OutboundResolveDialCompleted,
        /** @brief 开始中继。 */
        RelayStarted,
        /** @brief 观察到首次上行字节。 */
        RelayFirstUploadByte,
        /** @brief 观察到首次下行字节。 */
        RelayFirstDownloadByte,
        /** @brief 中继结束。 */
        RelayCompleted,
        /** @brief 会话关闭阶段的终态记录。 */
        SessionClosed,
    };

    /** @brief 轨迹阶段结果；None 表示该事件未记录终态结果。 */
    enum class SessionTraceOutcome : std::uint8_t
    {
        /** @brief 此事件没有终态结果。 */
        None,
        /** @brief 阶段成功完成。 */
        Succeeded,
        /** @brief 阶段失败。 */
        Failed,
    };

    /** @brief 当前阶段能够真实观察到的身份；零值表示该阶段没有该身份。 */
    struct SessionTraceIdentity final
    {
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 所属配置代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 会话标识。 */
        Prism::SessionId Session{};
        /** @brief 工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 已识别的账户标识。 */
        Prism::AccountId Account{};
        /** @brief 当前任务标识。 */
        Prism::TaskId Task{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 流标识。 */
        Prism::StreamId Stream{};
    };

    /** @brief 一条固定字段、无字符串负载的轨迹事件。 */
    struct SessionTraceRecord final
    {
        /** @brief 在所属工作线程轨迹环中的序号。 */
        std::uint64_t Sequence{0U};
        /** @brief 事件的 Unix 时间戳，单位为纳秒。 */
        std::int64_t UtcUnixNanoseconds{0};
        /** @brief 自接受连接以来的单调时钟耗时，单位为纳秒；观测时间早于接受时为零。 */
        std::uint64_t ElapsedNanoseconds{0U};
        /** @brief 事件发生时已知的身份。 */
        SessionTraceIdentity Identity{};
        /** @brief 事件所属的会话阶段。 */
        SessionTraceStage Stage{SessionTraceStage::TcpAccepted};
        /** @brief 该阶段记录的结果。 */
        SessionTraceOutcome Outcome{SessionTraceOutcome::None};
        /** @brief 阶段记录的失败代码；没有失败时为成功代码。 */
        Prism::Fault::Code Failure{Prism::Fault::Code::Success};
    };

    /** @brief 单 Worker 的连续读取位置；不同 Worker 的序号相互独立。 */
    struct SessionTraceCursor final
    {
        /** @brief 游标所属的工作线程。 */
        Prism::WorkerId Worker{};
        /** @brief 已扫描到的序号。 */
        std::uint64_t Sequence{0U};
    };

    /** @brief 指定 Worker 轨迹发生覆盖或并发改写时的明确信息。 */
    struct SessionTraceLoss final
    {
        /** @brief 统计所属的工作线程。 */
        Prism::WorkerId Worker{};
        /** @brief 该工作线程轨迹环累计被覆盖的记录数。 */
        std::uint64_t OverwrittenRecords{0U};
        /** @brief 从输入游标起因覆盖而无法读取的记录数。 */
        std::uint64_t LostSinceCursor{0U};
        /** @brief 本次读取中因槽位并发变化而跳过的记录数。 */
        std::uint64_t ConcurrentReadSkips{0U};
    };

    /** @brief 对真实已记录字段进行精确匹配；零值身份不参与过滤。 */
    struct SessionTraceQuery final
    {
        /** @brief 可选的进程过滤标识。 */
        Prism::ProcessId Process{};
        /** @brief 可选的配置代次过滤标识。 */
        Prism::GenerationId Generation{};
        /** @brief 可选的会话过滤标识。 */
        Prism::SessionId Session{};
        /** @brief 可选的工作线程过滤标识。 */
        Prism::WorkerId Worker{};
        /** @brief 可选的账户过滤标识。 */
        Prism::AccountId Account{};
        /** @brief 可选的任务过滤标识。 */
        Prism::TaskId Task{};
        /** @brief 可选的父任务过滤标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 可选的流过滤标识。 */
        Prism::StreamId Stream{};
        /** @brief 各工作线程上一次扫描到的位置。 */
        std::vector<SessionTraceCursor> Cursors;
        /** @brief 每个工作线程最多返回的匹配记录数；单环读取按环容量截断。 */
        std::size_t LimitPerWorker{256U};
    };

    /** @brief Process 读取多条 Worker 环形轨迹后的值快照。 */
    struct SessionTraceSnapshot final
    {
        /** @brief 查询所属的进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 本页匹配的轨迹记录。 */
        std::vector<SessionTraceRecord> Records;
        /** @brief 各工作线程本次扫描后的位置。 */
        std::vector<SessionTraceCursor> Cursors;
        /** @brief 各工作线程报告的覆盖和并发读取损失。 */
        std::vector<SessionTraceLoss> Loss;
        /** @brief 是否仍有未扫描的记录。 */
        bool HasMore{false};
    };
} // namespace Prism::Runtime
