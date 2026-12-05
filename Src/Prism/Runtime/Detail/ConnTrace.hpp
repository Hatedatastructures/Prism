/** @file ConnTrace.hpp @brief TCP listener 接入时钟和初始轨迹事件 owner。 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <chrono>
#include <memory>

namespace Prism::Runtime::Detail
{
    /** @brief 保存连接接收和投递时的墙上时钟与单调时钟时间。 */
    struct ListenerSessionTraceTiming final
    {
        /** @brief accept 完成时的系统时钟时间。 */
        std::chrono::system_clock::time_point AcceptedWall{};
        /** @brief accept 完成时的单调时钟时间。 */
        std::chrono::steady_clock::time_point AcceptedMonotonic{};
        /** @brief 投递到 worker 前记录的系统时钟时间。 */
        std::chrono::system_clock::time_point DispatchWall{};
        /** @brief 投递到 worker 前记录的单调时钟时间。 */
        std::chrono::steady_clock::time_point DispatchMonotonic{};
    };

    /**
     * @brief 创建关联 worker 的轨迹 writer，并记录 accept 与 dispatch 时刻。
     * @tparam Admission 提供会话身份、代次和接入时钟的请求类型。
     * @param Request 同步借用的接入请求。
     * @param WorkerValue 同步借用的 worker；可为空。
     * @return 创建成功返回 writer；worker 为空、会话标识为零或发生异常时返回空。
     * @note 写入轨迹须由所属 worker 执行器调用。
     */
    template <typename Admission>
    [[nodiscard]] inline auto MakeListenerSessionTraceWriter(const Admission& Request,
                                                             Worker* WorkerValue) noexcept
        -> std::shared_ptr<SessionTraceWriter>
    {
        if (!WorkerValue || Request.Info.Id == 0U)
        {
            return {};
        }
        try
        {
            const SessionTraceIdentity Identity{WorkerValue->Process(), Request.Generation(),
                                                Prism::SessionId{Request.Info.Id}, WorkerValue->Id()};
            auto Trace = std::make_shared<SessionTraceWriter>(WorkerValue->TraceRing(), Identity,
                                                              Request.TraceTiming.AcceptedMonotonic);
            Trace->RecordAt(SessionTraceWriter::SessionTraceRecordRequest{
                .Stage = SessionTraceStage::TcpAccepted,
                .Outcome = SessionTraceOutcome::Succeeded,
                .Failure = Prism::Fault::Code::Success,
                .Wall = Request.TraceTiming.AcceptedWall,
                .Monotonic = Request.TraceTiming.AcceptedMonotonic});
            Trace->RecordAt(SessionTraceWriter::SessionTraceRecordRequest{
                .Stage = SessionTraceStage::WorkerDispatchAccepted,
                .Outcome = SessionTraceOutcome::Succeeded,
                .Failure = Prism::Fault::Code::Success,
                .Wall = Request.TraceTiming.DispatchWall,
                .Monotonic = Request.TraceTiming.DispatchMonotonic});
            return Trace;
        }
        catch (...)
        {
            return {};
        }
    }
}
