/** @file AsyncQueue.hpp
 * @brief 唯一记录队列的非阻塞准入与控制 barrier。
 */
#pragma once
#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/State.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/Worker.hpp>
#include <Prism/Telemetry/Diagnostic/Context/SubmitRequest.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/LogRecord.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <mutex>
#include <optional>
#include <thread>

namespace Prism::Diagnose::Detail
{
    /** @brief 在异步后端无法使用时同步输出经处理的诊断记录。 */
    class EmergencyWriter final
    {
    public:
        /**
         * @brief 设置应急输出目标。
         * @param Destination 写入目标；默认使用标准错误流，传入 nullptr 会使后续写入失败。
         */
        explicit EmergencyWriter(std::FILE* Destination = stderr) noexcept : Destination_(Destination)
        {
        }

        /**
         * @brief 对一条记录执行脱敏、限长并同步写入目标文件流。
         * @param Record 已拥有消息和上下文的记录；单次输出最多 MaxFallbackBytes 字节，包含换行。
         * @return 完整写入并 flush 成功时返回 true；目标为空、门闩竞争、写入失败或异常时返回 false，
         *         不等待其他应急写入完成。
         */
        auto Write(const SubmissionRecord& Record)
            -> bool
        {
            if (Destination_ == nullptr || Gate_.test_and_set(std::memory_order_acquire))
            {
                return false;
            }

            /** @brief 离开应急写入范围时释放写入门。 */
            struct GateRelease final
            {
                /** @brief 外部拥有的应急写入门。 */
                std::atomic_flag& Gate;

                /** @brief 释放门闩并允许后续应急写入。 */
                ~GateRelease()
                {
                    Gate.clear(std::memory_order_release);
                }
            } Release{Gate_};

            auto Payload = Text::RedactSensitiveText(BuildPayload(Record));
            auto [Bounded, Unused] = TruncateUtf8(Payload, MaxFallbackBytes - 1U);
            (void)Unused;
            Bounded.push_back('\n');
            return std::fwrite(Bounded.data(), 1U, Bounded.size(), Destination_) == Bounded.size() &&
                std::fflush(Destination_) == 0;
        }

        /** @brief 单条应急输出的最大字节数，包含换行。 */
        static constexpr std::size_t MaxFallbackBytes = 2048U;

    private:
        /** @brief 防止多个调用同时写入同一文件流。 */
        std::atomic_flag Gate_ = ATOMIC_FLAG_INIT;
        /** @brief 非拥有输出指针，生命周期由构造方保证。 */
        std::FILE* Destination_{nullptr};
    };

    /** @brief 门闩持有期间独占 producer；释放与归还不分配。 */
    class SubmissionGate final
    {
    public:
        /**
         * @brief 尝试取得提交门闩。
         * @param Gate 由提交方共享并保持有效的门闩。
         */
        explicit SubmissionGate(std::atomic_flag& Gate) noexcept
            : Gate_(Gate), Acquired_(!Gate.test_and_set(std::memory_order_acquire))
        {
        }

        /** @brief 已取得门闩时释放。 */
        ~SubmissionGate()
        {
            if (Acquired_)
            {
                Gate_.clear(std::memory_order_release);
            }
        }

        /**
         * @brief 检查构造时是否取得门闩。
         * @return 取得门闩时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Acquired() const noexcept
            -> bool
        {
            return Acquired_;
        }

    private:
        /** @brief 外部拥有的提交门闩。 */
        std::atomic_flag& Gate_;
        /** @brief 构造时是否取得门闩。 */
        bool Acquired_;
    };

    /** @brief 有界自旋入队门闩，缩短临界区竞争下的误丢概率且不无限阻塞。 */
    class BoundedEnqueueGate final
    {
    public:
        /**
         * @brief 在有界次数内尝试取得入队门闩。
         * @param Gate 由提交方共享并保持有效的门闩。
         * @param Waiters 等待门闩释放的停机或异常处理线程计数。
         */
        BoundedEnqueueGate(std::atomic_flag& Gate, std::atomic<std::uint32_t>& Waiters) noexcept
            : Gate_(Gate), Waiters_(Waiters)
        {
            constexpr std::size_t MaxSpins = 64U;
            for (std::size_t Spin = 0U; Spin < MaxSpins; ++Spin)
            {
                if (!Gate_.test(std::memory_order_relaxed) &&
                    !Gate_.test_and_set(std::memory_order_acquire))
                {
                    Acquired_ = true;
                    return;
                }
                if ((Spin & 15U) == 15U)
                {
                    std::this_thread::yield();
                }
            }
        }

        /** @brief 已取得门闩时释放并在有等待者时唤醒。 */
        ~BoundedEnqueueGate()
        {
            if (Acquired_)
            {
                Gate_.clear(std::memory_order_seq_cst);
                if (Waiters_.load(std::memory_order_seq_cst) != 0U)
                {
                    Gate_.notify_all();
                }
            }
        }

        /**
         * @brief 检查构造时是否取得门闩。
         * @return 取得门闩时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Acquired() const noexcept
            -> bool
        {
            return Acquired_;
        }

    private:
        /** @brief 外部拥有的提交门闩。 */
        std::atomic_flag& Gate_;
        /** @brief 外部拥有的门闩等待者计数。 */
        std::atomic<std::uint32_t>& Waiters_;
        /** @brief 是否成功取得门闩。 */
        bool Acquired_{false};
    };

    /** @brief 维护正在等待控制通知的线程计数。 */
    class ControlWaiterGuard final
    {
    public:
        /**
         * @brief 登记当前控制等待者。
         * @param Counter 借用的等待者计数器。
         */
        explicit ControlWaiterGuard(std::atomic<std::uint32_t>& Counter) noexcept : Counter_(Counter)
        {
            Counter_.fetch_add(1U, std::memory_order_acq_rel);
        }

        /** @brief 注销当前控制等待者。 */
        ~ControlWaiterGuard() noexcept
        {
            Counter_.fetch_sub(1U, std::memory_order_acq_rel);
        }

        ControlWaiterGuard(const ControlWaiterGuard&) = delete;
        auto operator=(const ControlWaiterGuard&) -> ControlWaiterGuard& = delete;

    private:
        /** @brief 借用的等待者计数器。 */
        std::atomic<std::uint32_t>& Counter_;
    };

    /** @brief 负责诊断记录的异步队列预约、捕获和发布。 */
    class AsyncQueue final
    {
    public:
        /**
         * @brief 判断配置级别是否允许请求级别记录。
         * @param Configured 配置的日志级别。
         * @param Requested 待记录条目的日志级别。
         * @return 允许写出时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ShouldWrite(const LogLevel Configured, const LogLevel Requested) noexcept
            -> bool
        {
            return IsLevelEnabled(Configured, Requested);
        }

        /**
         * @brief 先取得实际队列槽，再同步捕获全部输入，最后一次发布。
         * @param State 提交目标及其有界队列。
         * @param Request 同步借用并复制的提交输入。
         * @return Accepted 表示已入队而非已渲染或落盘；容量、竞争或捕获失败返回相应状态。
         * @details 停止接入不清除已接受记录。
         */
        [[nodiscard]] static auto Submit(BackState& State, const SubmitRequest& Request) noexcept
            -> SubmitAck
        {
            if (!State.Accepting_.load(std::memory_order_acquire) || !Request.Epoch ||
                Request.Epoch->Value().Closed.load(std::memory_order_acquire))
            {
                return {SubmissionStatus::Stopped, 0U};
            }
            const auto Capacity = State.Settings_.Logging.QueueCapacity;
            if (State.Write_.load(std::memory_order_acquire) - State.Read_.load(std::memory_order_acquire) >=
                Capacity)
            {
                return QueueFailure(State, Request);
            }
            auto Acquired = State.Snapshots_.Acquire();
            if (!Acquired)
            {
                if (Acquired.error() == SnapshotAcquireFailure::Capacity)
                    return QueueFailure(State, Request);
                State.CaptureFailures_.fetch_add(1U, std::memory_order_relaxed);
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::ResourceUnavailable}};
            }
            auto Record = std::move(*Acquired);
            const auto& EpochSettings = Request.Epoch->Value().Settings;
            const auto Captured =
                CaptureMessageValue(Record->Message, Request, EpochSettings.Logging.Formatting);
            if (Captured.Failed())
            {
                State.Snapshots_.Recycle(std::move(Record));
                State.CaptureFailures_.fetch_add(1U, std::memory_order_relaxed);
                return {SubmissionStatus::Failed, 0U, Captured};
            }
            if (!Request.Context || !Record->Context.Capture(*Request.Context, EpochSettings.Mode))
            {
                State.Snapshots_.Recycle(std::move(Record));
                State.CaptureFailures_.fetch_add(1U, std::memory_order_relaxed);
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::ResourceUnavailable}};
            }
            Record->Epoch = Request.Epoch;
            Record->Level = Request.Level;
            Record->Kind = Request.Kind;
            Record->Command = QueueCommand::Message;
            Record->TimestampMilliseconds =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                        .count());

            BoundedEnqueueGate Gate(State.EnqueueGate_, State.EnqueueWaiters_);
            if (!Gate.Acquired())
            {
                State.Snapshots_.Recycle(std::move(Record));
                return QueueFailure(State, Request);
            }
            if (!State.Accepting_.load(std::memory_order_acquire))
            {
                State.Snapshots_.Recycle(std::move(Record));
                return {SubmissionStatus::Stopped, 0U};
            }
            const auto Write = State.Write_.load(std::memory_order_relaxed);
            if (Write - State.Read_.load(std::memory_order_acquire) >= Capacity)
            {
                State.Snapshots_.Recycle(std::move(Record));
                return QueueFailure(State, Request);
            }
            const auto Sequence = State.NextSequence_.load(std::memory_order_relaxed);
            if (Write == UINT64_MAX || Sequence == UINT64_MAX)
            {
                State.Snapshots_.Recycle(std::move(Record));
                State.CaptureFailures_.fetch_add(1U, std::memory_order_relaxed);
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::ResourceUnavailable}};
            }
            Record->Sequence = Sequence;
            State.NextSequence_.store(Sequence + 1U, std::memory_order_relaxed);
            State.Queue_[Write % Capacity] = std::move(Record);
            Publish(State, Write);
            return {SubmissionStatus::Accepted, Sequence};
        }

        /**
         * @brief 非阻塞提交 flush；容量不足时跳过，最终关闭仍执行真实 flush。
         * @param State 接收 flush 命令的共享队列状态。
         */
        static auto Flush(BackState& State) noexcept
            -> void
        {
            (void)TryControl(State, QueueCommand::Flush, 0U);
        }

        /**
         * @brief 禁止新消息；已入队记录继续保活到消费完成。
         * @param State 停止接入新消息的共享队列状态。
         */
        static auto Stop(BackState& State) noexcept
            -> void
        {
            State.Accepting_.store(false, std::memory_order_release);
        }

        /**
         * @brief 控制线程以同一绝对截止时间完成非阻塞入队与 barrier 等待。
         * @param State 提交目标及其有界队列。
         * @param Deadline barrier 必须完成的绝对截止时刻。
         * @return Flushed 表示 barrier 已完成；超时、竞争或 worker 失败返回对应状态。
         * @note 只能在非协程控制线程调用；没有 block overflow policy 或临时 logger/promise。
         */
        [[nodiscard]] static auto DrainOnControlThread(BackState& State,
            const std::chrono::steady_clock::time_point Deadline)
            -> SubmitAck
        {
            SubmissionGate Barrier(State.BarrierGate_);
            if (!Barrier.Acquired())
            {
                return {SubmissionStatus::Dropped, 0U, {Prism::Fault::Code::ResourceUnavailable}};
            }
            ControlWaiterGuard Waiter(State.ControlWaiters_);
            const auto Id = State.NextBarrier_.load(std::memory_order_relaxed);
            if (Id == UINT64_MAX)
            {
                return {SubmissionStatus::Failed, 0U};
            }
            State.NextBarrier_.store(Id + 1U, std::memory_order_relaxed);
            for (;;)
            {
                if (std::chrono::steady_clock::now() >= Deadline)
                {
                    return {SubmissionStatus::TimedOut, 0U, {Prism::Fault::Code::Timeout}};
                }
                const auto Attempt = TryControl(State, QueueCommand::Barrier, Id);
                if (Attempt == ControlAttempt::Published)
                {
                    break;
                }
                if (Attempt == ControlAttempt::AllocationFailed)
                {
                    return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::ResourceUnavailable}};
                }
                if (State.WorkerFailed_.load(std::memory_order_acquire))
                {
                    return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::IoError}};
                }
                std::unique_lock Lock(State.ControlMutex_);
                const auto Retry =
                    (std::min)(Deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds{1});
                State.ControlChanged_.wait_until(Lock, Retry);
            }
            std::unique_lock Lock(State.ControlMutex_);
            const auto Ready = State.ControlChanged_.wait_until(Lock, Deadline,
                [&State, Id]
                {
                    return State.CompletedBarrier_.load(std::memory_order_acquire) >= Id ||
                        State.WorkerFailed_.load(std::memory_order_acquire);
                });
            if (!Ready)
            {
                return {SubmissionStatus::TimedOut, 0U, {Prism::Fault::Code::Timeout}};
            }
            if (State.WorkerFailed_.load(std::memory_order_acquire))
            {
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::IoError}};
            }
            if (State.CompletedBarrierTicks_.load(std::memory_order_acquire) >
                Deadline.time_since_epoch().count())
            {
                return {SubmissionStatus::TimedOut, 0U, {Prism::Fault::Code::Timeout}};
            }
            const auto Status = State.BarrierStatus_.load(std::memory_order_acquire);
            if (Status != SubmissionStatus::Flushed)
            {
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::IoError}};
            }
            return {SubmissionStatus::Flushed, State.BarrierWrittenSequence_.load(std::memory_order_acquire)};
        }

    private:
        /** @brief 控制记录入队尝试的结果。 */
        enum class ControlAttempt : std::uint8_t
        {
            /** @brief 控制记录已发布到队列。 */
            Published,
            /** @brief 门闩、容量或 worker 状态要求重试。 */
            Retry,
            /** @brief 快照分配失败。 */
            AllocationFailed
        };

        /**
         * @brief 将提交输入捕获到记录消息。
         * @param Message 本次提交拥有的目标消息。
         * @param Request 仅本次调用借用的提交输入。
         * @param Limits 消息格式化限制。
         * @return 捕获成功时为空错误，否则返回捕获失败。
         */
        [[nodiscard]] static auto CaptureMessageValue(DelayMsg& Message, const SubmitRequest& Request,
            const FmtLimits& Limits) noexcept
            -> Prism::Fault::Failure
        {
            if (Request.Capture)
            {
                return Request.Capture(Message, Request.Input, Limits);
            }
            return Message.CaptureText(Request.Message, Limits);
        }

        /**
         * @brief 发布已写入队列的槽位。
         * @param State 已预留队列槽位的共享状态。
         * @param Write 本次发布使用的槽位序号。
         */
        static auto Publish(BackState& State, const std::uint64_t Write) noexcept
            -> void
        {
            State.Write_.store(Write + 1U, std::memory_order_seq_cst);
            State.ObserveQueueHighWatermark(State.QueueSize());
            if (State.WorkerSleeping_.load(std::memory_order_seq_cst))
            {
                BackWorker::Wake(State);
            }
        }

        /**
         * @brief 尝试向队列发布一条控制记录。
         * @param State 提交目标及其有界队列。
         * @param Command 要发布给 worker 的控制命令。
         * @param Id 本次 barrier 的控制标识；其他命令不使用。
         * @return 发布结果或下一次尝试所需的条件。
         */
        [[nodiscard]] static auto TryControl(BackState& State, const QueueCommand Command,
            const std::uint64_t Id) noexcept
            -> ControlAttempt
        {
            BoundedEnqueueGate Gate(State.EnqueueGate_, State.EnqueueWaiters_);
            if (!Gate.Acquired() || State.WorkerFailed_.load(std::memory_order_acquire) ||
                State.Stopping_.load(std::memory_order_acquire))
            {
                return ControlAttempt::Retry;
            }
            const auto Write = State.Write_.load(std::memory_order_relaxed);
            if (Write == UINT64_MAX ||
                Write - State.Read_.load(std::memory_order_acquire) >= State.Settings_.Logging.QueueCapacity)
            {
                return ControlAttempt::Retry;
            }
            auto Acquired = State.Snapshots_.Acquire();
            if (!Acquired)
            {
                if (Acquired.error() == SnapshotAcquireFailure::Allocation)
                {
                    return ControlAttempt::AllocationFailed;
                }
                return ControlAttempt::Retry;
            }
            auto Record = std::move(*Acquired);
            Record->Command = Command;
            Record->BarrierId = Id;
            State.Queue_[Write % State.Settings_.Logging.QueueCapacity] = std::move(Record);
            Publish(State, Write);
            return ControlAttempt::Published;
        }

        /**
         * @brief 记录一次队列拒绝并生成提交回执。
         * @param State 拒绝提交的共享状态。
         * @param Request 被拒绝的提交输入。
         * @return Dropped 回执及资源不可用错误。
         */
        [[nodiscard]] static auto QueueFailure(BackState& State, const SubmitRequest& Request) noexcept
            -> SubmitAck
        {
            State.Dropped_[static_cast<std::size_t>(Request.Level)].fetch_add(1U, std::memory_order_relaxed);
            if (Request.Kind == SubmissionKind::Audit)
            {
                State.TerminalFailures_.fetch_add(1U, std::memory_order_relaxed);
            }
            return {SubmissionStatus::Dropped, 0U, {Prism::Fault::Code::ResourceUnavailable}};
        }
    };
} // namespace Prism::Diagnose::Detail
