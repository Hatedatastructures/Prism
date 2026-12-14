/** @file State.hpp
 * @brief 唯一有界记录队列、generation epoch 与物理 sink owner 的 process owner。
 */
#pragma once

#include <Prism/Infra/Text/View.hpp>
#include <Prism/Telemetry/Diagnostic/Context/Epoch.hpp>
#include <Prism/Telemetry/Diagnostic/Context/EpochGate.hpp>
#include <Prism/Telemetry/Diagnostic/Context/SnapshotPool.hpp>
#include <Prism/Telemetry/Diagnostic/LogOptions.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/Path.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/Set.hpp>
#include <Prism/Telemetry/Diagnostic/SubmitAck.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace Prism::Diagnose::Detail
{
    /** @brief worker 退休 epoch 时保留关闭回执与其唯一物理路径 key。 */
    struct EpochRegistration final
    {
        /** @brief 不延长寿命的渲染代次观察句柄。 */
        std::weak_ptr<RenderEpoch> Epoch;
        /** @brief 独立保留的代次关闭观察状态。 */
        std::shared_ptr<RenderEpochCloseState> CloseState;
        /** @brief 代次使用的唯一物理输出路径 key。 */
        std::filesystem::path Path;
    };

    /**
     * @brief 管理唯一有界队列和后台线程；活动输出 epoch 可热替换。
     * @details 队列槽 pin 渲染代次直至消费。
     */
    class BackState final
    {
    public:
        /** @brief 可索引的日志级别数量。 */
        static constexpr std::size_t LevelCount = static_cast<std::size_t>(LogLevel::Off) + 1U;
        /** @brief 最多保留的输出 epoch 数。 */
        static constexpr std::size_t MaxRetainedEpochs = 8U;
        /** @brief 最多持有的输出路径数。 */
        static constexpr std::size_t MaxPathOwners = 8U;

        /**
         * @brief 初始化后台队列及其资源。
         * @param OwnerId 后台所有者标识。
         * @param Settings 按值接管的已验证队列和输出设置。
         */
        BackState(const std::uint64_t OwnerId, BackendSettings Settings)
            : OwnerId_(OwnerId), Settings_(std::move(Settings)),
              Queue_(
                  std::make_unique<std::unique_ptr<SubmissionSnapshot>[]>(Settings_.Logging.QueueCapacity)),
              Snapshots_(Settings_.Logging.QueueCapacity), Wake_(std::make_shared<BackendWakeSignal>())
        {
            Epochs_.reserve(MaxRetainedEpochs);
        }

        /**
         * @brief 禁止复制后台状态。
         * @param 1 不允许复制的状态。
         */
        BackState(const BackState&) = delete;

        /**
         * @brief 禁止复制赋值后台状态。
         * @param 1 不允许复制的状态。
         * @return 不提供复制赋值结果。
         */
        auto operator=(const BackState&) -> BackState& = delete;

        /**
         * @brief 读取队列当前占用的槽数。
         * @return 两次原子读取得到的写入与读取计数差。
         */
        [[nodiscard]] auto QueueSize() const noexcept
            -> std::size_t
        {
            const auto Read = Read_.load(std::memory_order_acquire);
            const auto Write = Write_.load(std::memory_order_acquire);
            return static_cast<std::size_t>(Write - Read);
        }

        /**
         * @brief 读取队列占用高水位。
         * @return 上次重置后记录的最大占用槽数。
         */
        [[nodiscard]] auto QueueHighWatermark() const noexcept
            -> std::size_t
        {
            return QueueHighWatermark_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 用观测值更新队列占用高水位。
         * @param Value 本次观测的占用槽数。
         * @details 仅当 Value 更大时更新。
         */
        auto ObserveQueueHighWatermark(const std::size_t Value) noexcept
            -> void
        {
            auto Previous = QueueHighWatermark_.load(std::memory_order_relaxed);
            while (Value > Previous &&
                !QueueHighWatermark_.compare_exchange_weak(Previous, Value, std::memory_order_relaxed))
            {
            }
        }

        /**
         * @brief 将队列占用高水位重置为当前槽数。
         * @details 在读取与写入可能并发时记录近似值。
         */
        auto ResetQueueHighWatermark() noexcept
            -> void
        {
            QueueHighWatermark_.store(QueueSize(), std::memory_order_relaxed);
        }

        /**
         * @brief 读取指定级别的丢弃记录数。
         * @param Level 要查询的日志级别。
         * @return 对应级别的丢弃数；级别超出范围时返回零。
         */
        [[nodiscard]] auto Dropped(const LogLevel Level) const noexcept
            -> std::uint64_t
        {
            if (static_cast<std::size_t>(Level) >= LevelCount)
            {
                return 0U;
            }
            return Dropped_[static_cast<std::size_t>(Level)].load(std::memory_order_relaxed);
        }

        /**
         * @brief 读取丢弃的审计记录数。
         * @return 已记录的丢弃次数。
         */
        [[nodiscard]] auto TerminalFailures() const noexcept
            -> std::uint64_t
        {
            return TerminalFailures_.load(std::memory_order_relaxed);
        }

    private:
        /** @brief 允许 BackOwner 管理队列、epoch 和输出资源。 */
        friend class BackOwner;
        /** @brief 允许 BackBridge 读取关闭状态并提交记录。 */
        friend class BackBridge;
        /** @brief 允许 AsyncQueue 访问唯一队列和控制计数。 */
        friend class AsyncQueue;
        /** @brief 允许 BackWorker 消费队列并发布输出结果。 */
        friend class BackWorker;
        /** @brief 允许测试取得生命周期和队列观察状态。 */
        friend struct BackendLifecycleTestAccess;

        /**
         * @brief 刷新当前持有的文件和控制台输出。
         * @return 无既有 sink 失败且所有必需 flush 成功时为 true，否则为 false。
         * @details 任一失败会设置粘滞失败标志。
         */
        [[nodiscard]] auto FlushOutputs() noexcept
            -> bool
        {
            std::lock_guard Lock(EpochGate_);
            bool Succeeded = !SinkFailure_.load(std::memory_order_acquire);
            bool FlushConsole = ConsoleOutputSeen_;
            for (const auto& Entry : Epochs_)
            {
                if (const auto Epoch = Entry.Epoch.lock())
                {
                    const auto Sinks = Epoch->Sinks.load(std::memory_order_acquire);
                    FlushConsole = FlushConsole || (Sinks && Sinks->ConsoleEnabled());
                }
            }
            for (const auto& [Path, Owner] : PathOwners_)
            {
                (void)Path;
                Succeeded = Owner->Flush() && Succeeded;
            }
            if (FlushConsole)
            {
                Succeeded = SinkSet::FlushConsole() && Succeeded;
            }
            if (!Succeeded)
            {
                SinkFailure_.store(true, std::memory_order_release);
            }
            return Succeeded;
        }

        /** @brief 清理失效 epoch 与独占路径并记录关闭失败。 */
        auto CleanupRetiredResources() noexcept
            -> void
        {
            std::lock_guard Lock(EpochGate_);
            auto Entry = Epochs_.begin();
            while (Entry != Epochs_.end())
            {
                if (!Entry->Epoch.expired())
                {
                    ++Entry;
                    continue;
                }
                bool Failed = false;
                const auto Owner = PathOwners_.find(Entry->Path);
                if (Owner != PathOwners_.end() && Owner->second.use_count() == 1)
                {
                    Failed = !Owner->second->Close();
                    if (Failed)
                    {
                        SinkFailure_.store(true, std::memory_order_release);
                        SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
                    }
                    PathOwners_.erase(Owner);
                }
                Entry->CloseState->Failed.store(Failed, std::memory_order_release);
                Entry->CloseState->Closed.store(true, std::memory_order_release);
                Entry = Epochs_.erase(Entry);
            }
            auto Path = PathOwners_.begin();
            while (Path != PathOwners_.end())
            {
                if (Path->second.use_count() != 1)
                {
                    ++Path;
                    continue;
                }
                if (!Path->second->Close())
                {
                    SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
                }
                Path = PathOwners_.erase(Path);
            }
        }

        /**
         * @brief 停止接收并关闭输出资源。
         * @return 无既有 sink 失败且必需刷新、代次和路径关闭均成功时返回 true，否则为 false。
         */
        [[nodiscard]] auto CloseOutputs() noexcept
            -> bool
        {
            std::lock_guard Lock(EpochGate_);
            Accepting_.store(false, std::memory_order_release);
            ActiveEpoch_.store(Prism::Diagnose::RenderEpochPin{}, std::memory_order_release);
            bool Succeeded = !SinkFailure_.load(std::memory_order_acquire);
            if (ConsoleOutputSeen_)
            {
                const auto ConsoleFlushed = SinkSet::FlushConsole();
                if (!ConsoleFlushed)
                {
                    SinkFailure_.store(true, std::memory_order_release);
                }
                Succeeded = ConsoleFlushed && Succeeded;
            }
            for (auto& Entry : Epochs_)
            {
                bool EpochSucceeded = !SinkFailure_.load(std::memory_order_acquire);
                const auto Owner = PathOwners_.find(Entry.Path);
                if (const auto Epoch = Entry.Epoch.lock())
                {
                    const auto Sinks = Epoch->Sinks.exchange({}, std::memory_order_acq_rel);
                    if (Sinks)
                    {
                        EpochSucceeded = Sinks->Close() && EpochSucceeded;
                    }
                    Epoch->Closed.store(true, std::memory_order_release);
                }
                if (Owner != PathOwners_.end())
                {
                    EpochSucceeded = Owner->second->Close() && EpochSucceeded;
                }
                Succeeded = EpochSucceeded && Succeeded;
                Entry.CloseState->Failed.store(!EpochSucceeded, std::memory_order_release);
                Entry.CloseState->Closed.store(true, std::memory_order_release);
            }
            for (auto& [Path, Owner] : PathOwners_)
            {
                (void)Path;
                Succeeded = Owner->Close() && Succeeded;
            }
            PathOwners_.clear();
            Epochs_.clear();
            if (!Succeeded)
            {
                SinkFailure_.store(true, std::memory_order_release);
            }
            FinalCloseSucceeded_.store(Succeeded, std::memory_order_release);
            return Succeeded;
        }

        /** @brief 持有此状态的后台所有者标识。 */
        const std::uint64_t OwnerId_;
        /** @brief 随状态持有的队列、代次和输出设置。 */
        const BackendSettings Settings_;
        /** @brief 存放消息和控制命令的有界快照槽数组。 */
        const std::unique_ptr<std::unique_ptr<SubmissionSnapshot>[]> Queue_;
        /** @brief 队列快照的受限申请与空闲缓存。 */
        SnapPool Snapshots_;
        /** @brief 用于唤醒后台工作线程的共享信号。 */
        const std::shared_ptr<BackendWakeSignal> Wake_;
        /** @brief 当前接收新记录和作为回退的输出代次 pin；关闭后为空。 */
        std::atomic<Prism::Diagnose::RenderEpochPin> ActiveEpoch_{};
        /** @brief 串行化代次登记、路径关闭和输出刷新。 */
        EpochGate EpochGate_;
        /** @brief 保留以观察代次退休及最终关闭结果的登记。 */
        std::vector<EpochRegistration> Epochs_;
        /** @brief 按规范化路径共享的物理文件输出 owner。 */
        std::map<std::filesystem::path, std::shared_ptr<PathSink>> PathOwners_;
        /** @brief 下一个分配的 epoch 标识。 */
        std::uint64_t NextEpochId_{1U};
        /** @brief 是否至少有一个已消费代次启用了控制台输出。 */
        bool ConsoleOutputSeen_{false};
        /** @brief 消费队列并执行最终刷新的工作线程。 */
        std::thread Worker_{};
        /** @brief worker 已读取的单调队列计数；按容量取模索引槽。 */
        alignas(64) std::atomic<std::uint64_t> Read_{0U};
        /** @brief 生产者已发布的单调队列计数；按容量取模索引槽。 */
        alignas(64) std::atomic<std::uint64_t> Write_{0U};
        /** @brief 下一条普通消息使用的单调提交序号。 */
        std::atomic<std::uint64_t> NextSequence_{1U};
        /** @brief 重置以来观测到的队列占用高水位。 */
        std::atomic<std::size_t> QueueHighWatermark_{0U};
        /** @brief 串行化消息和控制命令的入队与发布。 */
        std::atomic_flag EnqueueGate_ = ATOMIC_FLAG_INIT;
        /** @brief 正在等待入队门闩的停机或异常处理线程计数。 */
        std::atomic<std::uint32_t> EnqueueWaiters_{0U};
        /** @brief 是否仍接收新消息并允许准备或发布新代次。 */
        alignas(64) std::atomic<bool> Accepting_{true};
        /** @brief 是否已进入最终关闭且不再接收入队。 */
        std::atomic<bool> Stopping_{false};
        /** @brief 工作线程是否因未捕获异常停止。 */
        std::atomic<bool> WorkerFailed_{false};
        /** @brief 因入队竞争、容量或槽申请失败而丢弃的记录数。 */
        std::array<std::atomic<std::uint64_t>, LevelCount> Dropped_{};
        /** @brief 因队列失败而丢弃的审计记录数。 */
        std::atomic<std::uint64_t> TerminalFailures_{0U};
        /** @brief 队列额度、消息或上下文捕获失败的累计次数。 */
        std::atomic<std::uint64_t> CaptureFailures_{0U};
        /** @brief 消息因代次失效、sink 缺失或 worker 异常而未渲染的次数。 */
        std::atomic<std::uint64_t> RenderFailures_{0U};
        /** @brief 写出、刷新、清理或关闭输出的失败次数。 */
        std::atomic<std::uint64_t> SinkFailures_{0U};
        /** @brief 是否记录过使后续刷新或关闭失败的粘滞 sink 错误。 */
        std::atomic<bool> SinkFailure_{false};
        /** @brief 成功完成 sink 写出的普通消息数。 */
        std::atomic<std::uint64_t> Written_{0U};
        /** @brief 最近出队的普通消息序号。 */
        std::atomic<std::uint64_t> LastProcessedSequence_{0U};
        /** @brief 最近成功完成 sink 写出的消息序号。 */
        std::atomic<std::uint64_t> LastWrittenSequence_{0U};
        /** @brief 最近完成屏障在刷新时的最后写出序号快照。 */
        std::atomic<std::uint64_t> BarrierWrittenSequence_{0U};
        /** @brief 串行化控制线程 barrier 的原子门。 */
        std::atomic_flag BarrierGate_ = ATOMIC_FLAG_INIT;
        /** @brief 下一个控制屏障使用的单调标识。 */
        std::atomic<std::uint64_t> NextBarrier_{1U};
        /** @brief worker 最近完成的最大控制屏障标识。 */
        std::atomic<std::uint64_t> CompletedBarrier_{0U};
        /** @brief 屏障完成的 steady_clock 计数值。 */
        std::atomic<std::chrono::steady_clock::rep> CompletedBarrierTicks_{0};
        /** @brief 最近完成屏障的 Flushed 或 Failed 结果。 */
        std::atomic<SubmissionStatus> BarrierStatus_{SubmissionStatus::Failed};
        /** @brief CloseOutputs 报告的整体成功结果。 */
        std::atomic<bool> FinalCloseSucceeded_{false};
        /** @brief worker 退出前最终输出刷新是否成功。 */
        std::atomic<bool> FinalFlushSucceeded_{false};
        /** @brief 唤醒控制线程以重试或读取 barrier 结果。 */
        std::condition_variable ControlChanged_{};
        /** @brief 保护屏障完成字段与控制通知的互斥锁。 */
        std::mutex ControlMutex_{};
        /** @brief 当前正在等待重试或屏障完成的控制线程数。 */
        std::atomic<std::uint32_t> ControlWaiters_{0U};
        /** @brief 后台 worker 当前是否准备或处于休眠等待状态。 */
        std::atomic<bool> WorkerSleeping_{false};
    };
} // namespace Prism::Diagnose::Detail
