/** @file Worker.hpp
 * @brief 单 worker 按 accepted epoch 格式化、轮转、写入和完成 flush。
 */
#pragma once

#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/State.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/LogRecord.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 线程 owner 的唯一执行入口；普通 sink I/O 失败只记录观察结果。 */
    class BackWorker final
    {
    public:
        /**
         * @brief 启动后端 worker 线程。
         * @param State 后端状态；线程运行期间须保持有效。
         */
        static auto Start(BackState& State)
            -> void
        {
            State.Worker_ = std::thread([&State] { Entry(State); });
        }

        /**
         * @brief 唤醒后端 worker 处理新提交或停止请求。
         * @param State 持有唤醒器的后端状态。
         */
        static auto Wake(BackState& State) noexcept
            -> void
        {
            State.Wake_->Notify();
        }

        /**
         * @brief 运行 worker 并在异常时收口队列与输出。
         * @param State 本次 worker 独占的后端状态。
         */
        static auto Entry(BackState& State) noexcept
            -> void
        {
            try
            {
                Run(State);
            }
            catch (...)
            {
                State.EnqueueWaiters_.fetch_add(1U, std::memory_order_seq_cst);
                while (State.EnqueueGate_.test_and_set(std::memory_order_seq_cst))
                {
                    State.EnqueueGate_.wait(true, std::memory_order_acquire);
                }
                State.EnqueueWaiters_.fetch_sub(1U, std::memory_order_release);
                State.Accepting_.store(false, std::memory_order_release);
                State.WorkerFailed_.store(true, std::memory_order_release);
                const auto Written = State.Write_.load(std::memory_order_acquire);
                const auto Read = State.Read_.exchange(Written, std::memory_order_acq_rel);
                State.RenderFailures_.fetch_add(Written - Read, std::memory_order_relaxed);
                for (auto Index = Read; Index < Written; ++Index)
                {
                    auto& Record = State.Queue_[Index % State.Settings_.Logging.QueueCapacity];
                    State.Snapshots_.Recycle(std::move(Record));
                }
                State.Snapshots_.Trim(0U);
                State.EnqueueGate_.clear(std::memory_order_seq_cst);
                if (State.EnqueueWaiters_.load(std::memory_order_seq_cst) != 0U)
                {
                    State.EnqueueGate_.notify_all();
                }
                State.ControlChanged_.notify_all();
                const auto Flushed = State.FlushOutputs();
                if (!Flushed)
                {
                    State.SinkFailure_.store(true, std::memory_order_release);
                    State.SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
                }
                State.FinalFlushSucceeded_.store(Flushed, std::memory_order_release);
            }
        }

    private:
        /** @brief 保存后端屏障标识和输出刷新的结果。 */
        struct BarrierCompletion final
        {
            /** @brief 已消费的屏障标识。 */
            std::uint64_t Id{0U};
            /** @brief 处理屏障时输出是否刷新成功。 */
            bool Flushed{false};
        };

        /**
         * @brief 持续消费队列直到停止且队列排空。
         * @param State 本次 worker 独占的后端状态。
         */
        static auto Run(BackState& State)
            -> void
        {
            for (;;)
            {
                auto Read = State.Read_.load(std::memory_order_relaxed);
                std::size_t BatchCount = 0U;
                while (Read < State.Write_.load(std::memory_order_acquire))
                {
                    auto& Snapshot = State.Queue_[Read % State.Settings_.Logging.QueueCapacity];
                    const auto Completion = Consume(State, *Snapshot);
                    State.Snapshots_.Recycle(std::move(Snapshot));
                    ++Read;
                    State.Read_.store(Read, std::memory_order_release);
                    if (Completion || State.ControlWaiters_.load(std::memory_order_acquire) != 0U)
                    {
                        std::lock_guard Lock(State.ControlMutex_);
                        if (Completion)
                        {
                            auto Status = SubmissionStatus::Failed;
                            if (Completion->Flushed)
                            {
                                Status = SubmissionStatus::Flushed;
                            }
                            State.BarrierStatus_.store(Status, std::memory_order_relaxed);
                            State.BarrierWrittenSequence_.store(
                                State.LastWrittenSequence_.load(std::memory_order_acquire),
                                std::memory_order_relaxed);
                            State.CompletedBarrierTicks_.store(
                                std::chrono::steady_clock::now().time_since_epoch().count(),
                                std::memory_order_relaxed);
                            State.CompletedBarrier_.store(Completion->Id, std::memory_order_release);
                        }
                        State.ControlChanged_.notify_all();
                    }
                    ++BatchCount;
                    if ((BatchCount & 63U) == 0U)
                    {
                        State.CleanupRetiredResources();
                    }
                }
                const auto Wake = State.Wake_->Value.load(std::memory_order_acquire);
                State.WorkerSleeping_.store(true, std::memory_order_seq_cst);
                const bool Empty = State.Write_.load(std::memory_order_seq_cst) == Read;
                if (State.Stopping_.load(std::memory_order_seq_cst) && Empty)
                {
                    State.WorkerSleeping_.store(false, std::memory_order_relaxed);
                    break;
                }
                State.CleanupRetiredResources();
                if (Empty && State.Write_.load(std::memory_order_seq_cst) == Read)
                {
                    State.Snapshots_.Trim(16U);
                    State.Wake_->Value.wait(Wake, std::memory_order_acquire);
                }
                State.WorkerSleeping_.store(false, std::memory_order_relaxed);
            }
            State.Snapshots_.Trim(0U);
            const auto Flushed = State.FlushOutputs();
            if (!Flushed)
            {
                State.SinkFailure_.store(true, std::memory_order_release);
                State.SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
            }
            State.FinalFlushSucceeded_.store(Flushed, std::memory_order_release);
        }

        /**
         * @brief 处理一条提交快照。
         * @param State 提交所属的后端状态。
         * @param Snapshot 待处理的拥有型提交快照。
         * @return 屏障命令返回刷新结果，其他命令返回空值。
         */
        static auto Consume(BackState& State, const SubmissionSnapshot& Snapshot)
            -> std::optional<BarrierCompletion>
        {
            if (Snapshot.Command != QueueCommand::Message)
            {
                const auto Flushed = State.FlushOutputs();
                if (!Flushed)
                {
                    State.SinkFailure_.store(true, std::memory_order_release);
                    State.SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
                }
                if (Snapshot.Command == QueueCommand::Barrier)
                {
                    return BarrierCompletion{Snapshot.BarrierId, Flushed};
                }
                return std::nullopt;
            }
            if (!Snapshot.Epoch)
            {
                State.RenderFailures_.fetch_add(1U, std::memory_order_relaxed);
                State.LastProcessedSequence_.store(Snapshot.Sequence, std::memory_order_release);
                return std::nullopt;
            }
            const auto& Epoch = Snapshot.Epoch->Value();
            const auto Sinks = Epoch.Sinks.load(std::memory_order_acquire);
            if (!Sinks)
            {
                State.RenderFailures_.fetch_add(1U, std::memory_order_relaxed);
                State.LastProcessedSequence_.store(Snapshot.Sequence, std::memory_order_release);
                return std::nullopt;
            }
            SubmissionRecord Record;
            Record.Level = Snapshot.Level;
            Record.Kind = Snapshot.Kind;
            Record.Sequence = Snapshot.Sequence;
            Record.TimestampMilliseconds = Snapshot.TimestampMilliseconds;
            const auto Message = Snapshot.Message.Render();
            std::array<char, DelayMsg::RenderBytes> SafeMessage;
            const auto Safe = StoreFieldText(Message.Text, SafeMessage, true);
            Record.Message.assign(SafeMessage.data(), Safe.first);
            Record.MessageTruncated = Message.Truncated || Safe.second;
            Record.Context = Snapshot.Context.Decode(Epoch.Settings.Mode, Epoch.Settings.TraceSelection);
            const auto Payload = BuildPayload(Record);
            State.ConsoleOutputSeen_ = State.ConsoleOutputSeen_ || Sinks->ConsoleEnabled();
            const PathWritePolicy Policy{Epoch.Settings.Mode, Epoch.Settings.Logging.RotateBytes,
                Epoch.Settings.Logging.RotateFiles};
            if (Sinks->Write(Record.Level, Payload, Policy))
            {
                State.Written_.fetch_add(1U, std::memory_order_relaxed);
                State.LastWrittenSequence_.store(Record.Sequence, std::memory_order_release);
            }
            else
            {
                State.SinkFailure_.store(true, std::memory_order_release);
                State.SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
            }
            State.LastProcessedSequence_.store(Record.Sequence, std::memory_order_release);
            return std::nullopt;
        }
    };
} // namespace Prism::Diagnose::Detail
