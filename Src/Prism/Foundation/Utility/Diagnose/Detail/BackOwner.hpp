/** @file BackOwner.hpp
 * @brief 唯一日志记录队列、热 epoch 发布与最终输出退休。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/Detail/BackBridge.hpp>
#include <Prism/Foundation/Utility/Diagnose/Detail/BackWorker.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <exception>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /**
     * @brief 进程日志资源的唯一控制 owner；热更新只准备并发布输出 epoch。
     * @details 队列、worker 和路径 owner 保持唯一。
     */
    class BackOwner final
    {
        friend struct BackendLifecycleTestAccess;

    public:
        /** @brief 创建尚未安装后台的控制 owner。 */
        BackOwner() : OwnerId_(NextOwnerId())
        {
        }

        /**
         * @brief 禁止复制控制 owner。
         * @param 1 被禁止复制的对象。
         */
        BackOwner(const BackOwner&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止赋值的对象。
         * @return 此操作已禁用。
         */
        auto operator=(const BackOwner&)
            -> BackOwner& = delete;

        /** @brief 销毁 owner 时同步关闭后台并忽略关闭回执。 */
        ~BackOwner() noexcept
        {
            (void)Shutdown();
        }

        /**
         * @brief 安装并启动唯一的进程内诊断后端。
         * @param Settings 按值接收的安装配置；相同时返回幂等成功。
         * @return 成功表示初始化完成；配置、资源或 owner 冲突时返回分类错误。
         * @throws std::bad_alloc 分配后端资源失败时。
         * @note 相同配置已存在时直接成功，即使后台已停止接入。
         */
        [[nodiscard]] auto Install(BackendSettings Settings)
            -> std::expected<void, BackendError>
        {
            if (const auto Existing = SnapshotState())
            {
                const auto Epoch = Existing->ActiveEpoch_.load(std::memory_order_acquire);
                if (Epoch && SameSettings(Epoch->Value().Settings, Settings))
                {
                    return {};
                }
                return std::unexpected(BackendError{BackendErrorCode::ConfigurationConflict,
                                                    Settings.Logging.Directory.string(),
                                                    "Diagnose backend is already installed"});
            }
            if (const auto Invalid = Validate(Settings))
            {
                return std::unexpected(*Invalid);
            }
            const BackOwner* ExpectedOwner = nullptr;
            if (!OwnerSlot().compare_exchange_strong(ExpectedOwner, this, std::memory_order_acq_rel,
                                                     std::memory_order_acquire))
            {
                return std::unexpected(
                    BackendError{BackendErrorCode::OwnerConflict, Settings.Logging.Directory.string(),
                                 "another Diagnose backend owner is active in this process"});
            }
            auto FailureStage = BackendErrorCode::FileOpen;
            try
            {
                auto State = std::make_shared<BackState>(OwnerId_, Settings);
                const auto Initial = PrepareEpochForState(*State, Settings);
                if (!Initial)
                {
                    ReleaseOwner();
                    return std::unexpected(Initial.error());
                }
                State->ActiveEpoch_.store(*Initial, std::memory_order_release);
                (*Initial)->Value().Active.store(true, std::memory_order_release);
                FailureStage = BackendErrorCode::WorkerStart;
                BackWorker::Start(*State);
                State_.store(std::move(State), std::memory_order_release);
                LastShutdown_.store(SubmissionStatus::Stopped, std::memory_order_release);
                return {};
            }
            catch (const std::bad_alloc&)
            {
                ReleaseOwner();
                throw;
            }
            catch (const std::exception& Error)
            {
                ReleaseOwner();
                return std::unexpected(BackendError{FailureStage, {}, Error.what()});
            }
        }

        /**
         * @brief 准备未发布的新渲染代次。
         * @param Settings 按值接收并由新代次接管的候选配置。
         * @return 成功返回未发布 pin；未安装、停止接入或准备失败时返回分类错误。
         * @throws std::bad_alloc 分配代次资源失败时。
         * @note 队列容量和字节预算须与已安装值一致。
         * @note 其他未处理准备异常向调用方传播。
         */
        [[nodiscard]] auto PrepareEpoch(BackendSettings Settings)
            -> std::expected<Prism::Diagnose::RenderEpochPin, BackendError>
        {
            const auto State = SnapshotState();
            if (!State || !State->Accepting_.load(std::memory_order_acquire))
            {
                return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable,
                                                    {},
                                                    "Diagnose backend is not accepting epochs"});
            }
            return PrepareEpochForState(*State, std::move(Settings));
        }

        /**
         * @brief 尝试发布本 owner 的未关闭渲染代次。
         * @param Epoch 调用期间借用、发布成功后由活动槽保留的代次。
         * @return 成功发布或当前代次不早于候选时为 true；无效、已关闭或停止接入时为 false。
         * @note 相同 generation 按 epoch 标识判断新旧。
         */
        auto PublishEpoch(const Prism::Diagnose::RenderEpochPin& Epoch) noexcept
            -> bool
        {
            const auto State = SnapshotState();
            if (!State || !Epoch || Epoch->Value().OwnerId != State->OwnerId_ ||
                Epoch->Value().Closed.load(std::memory_order_acquire))
            {
                return false;
            }
            auto Current = State->ActiveEpoch_.load(std::memory_order_acquire);
            for (;;)
            {
                if (!State->Accepting_.load(std::memory_order_acquire))
                {
                    return false;
                }
                if (Current)
                {
                    const auto& CandidateSettings = Epoch->Value().Settings;
                    const auto& CurrentSettings = Current->Value().Settings;
                    if (CandidateSettings.GenerationId < CurrentSettings.GenerationId ||
                        (CandidateSettings.GenerationId == CurrentSettings.GenerationId &&
                         Epoch->Value().Id <= Current->Value().Id))
                    {
                        return true;
                    }
                }
                if (State->ActiveEpoch_.compare_exchange_weak(Current, Epoch, std::memory_order_acq_rel,
                                                              std::memory_order_acquire))
                {
                    Epoch->Value().Active.store(true, std::memory_order_release);
                    if (Current && &Current->Value() != &Epoch->Value())
                    {
                        Current->Value().Active.store(false, std::memory_order_release);
                    }
                    BackWorker::Wake(*State);
                    return true;
                }
            }
        }

        /**
         * @brief 读取当前发布的活动渲染代次。
         * @return 当前代次 pin；无后台或活动槽为空时为空。
         * @note 开始关闭但尚未执行 Shutdown 时仍可能返回代次。
         */
        [[nodiscard]] auto CurrentEpoch() const noexcept
            -> Prism::Diagnose::RenderEpochPin
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->ActiveEpoch_.load(std::memory_order_acquire);
            }
            return {};
        }

        /**
         * @brief 同步捕获并尝试提交一条诊断请求。
         * @param Request 调用期间借用、返回前完成捕获的请求。
         * @return Accepted 仅表示已入队；过滤、丢弃、停止或失败时返回对应回执。
         * @note Accepted 不代表已渲染或落盘。
         */
        [[nodiscard]] auto Submit(const SubReq& Request) noexcept
            -> SubmitAck
        {
            const auto State = SnapshotState();
            return BackBridge::Submit(Request, State.get());
        }

        /** @brief 封止新提交准入；不等待在途提交或后台退出。 */
        auto BeginShutdown() noexcept
            -> void
        {
            if (const auto State = SnapshotState())
            {
                AsyncQueue::Stop(*State);
            }
        }

        /** @brief 非阻塞地尝试提交 flush 命令；入队失败时跳过且不等待结果。 */
        auto Flush() noexcept
            -> void
        {
            if (const auto State = SnapshotState())
            {
                AsyncQueue::Flush(*State);
            }
        }

        /**
         * @brief 在非协程控制线程提交屏障并等待输出刷新。
         * @param Timeout 屏障入队与等待共用的相对超时。
         * @return 成功返回 Flushed 和最后写出序号；无后台、超时、竞争或失败返回对应回执。
         * @note 超时不撤销已接收记录；Flushed 不保证 fsync。
         */
        [[nodiscard]] auto DrainOnControlThread(const std::chrono::milliseconds Timeout) const
            -> SubmitAck
        {
            const auto State = SnapshotState();
            if (!State)
            {
                return {SubmissionStatus::Stopped, 0U};
            }
            if (Timeout < std::chrono::milliseconds::zero())
            {
                return {SubmissionStatus::TimedOut, 0U, {Prism::Fault::Code::Timeout}};
            }
            const auto Now = std::chrono::steady_clock::now();
            const auto Remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::time_point::max() - Now);
            if (Timeout > Remaining)
            {
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::InvalidArgument}};
            }
            return AsyncQueue::DrainOnControlThread(*State, Now + Timeout);
        }

        /**
         * @brief 停止入队、排空 worker 并关闭刷新后的输出资源。
         * @param State 本次调用独占关闭的后台状态，须继续存活至返回。
         * @return 成功返回 Closed 和最后写出序号；worker、flush、sink 或 close 失败返回 Failed 和零序号。
         * @note 仅成功关闭使用 Closed；其余关闭失败携带 IoError。
         */
        [[nodiscard]] static auto ShutdownState(BackState& State) noexcept
            -> SubmitAck
        {
            AsyncQueue::Stop(State);
            while (State.EnqueueGate_.test_and_set(std::memory_order_acquire))
            {
                State.EnqueueGate_.wait(true, std::memory_order_acquire);
            }
            State.Stopping_.store(true, std::memory_order_release);
            State.EnqueueGate_.clear(std::memory_order_release);
            State.EnqueueGate_.notify_all();
            BackWorker::Wake(State);
            if (State.Worker_.joinable())
            {
                State.Worker_.join();
            }
            const auto Closed = State.CloseOutputs();
            if (!Closed)
            {
                State.SinkFailures_.fetch_add(1U, std::memory_order_relaxed);
            }
            if (State.WorkerFailed_.load(std::memory_order_acquire) ||
                !State.FinalFlushSucceeded_.load(std::memory_order_acquire) || !Closed ||
                !State.FinalCloseSucceeded_.load(std::memory_order_acquire) ||
                State.SinkFailures_.load(std::memory_order_relaxed) != 0U)
            {
                return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::IoError}};
            }
            return {SubmissionStatus::Closed, State.LastWrittenSequence_.load(std::memory_order_acquire)};
        }

        /**
         * @brief 停止接入、同步排空并关闭后台。
         * @return 有状态时返回本次关闭回执；状态已取走时返回上次状态及零序号。
         * @note 未取得状态的并发调用不会等待首次关闭完成。
         */
        [[nodiscard]] auto Shutdown() noexcept
            -> SubmitAck
        {
            BeginShutdown();
            const auto State = State_.exchange({}, std::memory_order_acq_rel);
            if (!State)
            {
                return {LastShutdown_.load(std::memory_order_acquire), 0U};
            }
            const auto Result = ShutdownState(*State);
            LastShutdown_.store(Result.Status, std::memory_order_release);
            ReleaseOwner();
            return Result;
        }

        /**
         * @brief 检查后台状态是否存在且仍接收提交。
         * @return 两个条件同时成立时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsInstalled() const noexcept
            -> bool
        {
            const auto State = SnapshotState();
            return State && State->Accepting_.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取指定级别因队列竞争、容量或快照分配而丢弃的记录数。
         * @param Level 要查询的日志级别。
         * @return 丢弃条数；级别越界或无后台状态时为零。
         */
        [[nodiscard]] auto Dropped(const LogLevel Level) const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->Dropped(Level);
            }
            return 0U;
        }

        /**
         * @brief 读取队列占用槽位的高水位。
         * @return 上次重置以来记录的最大占用槽数；无后台状态时为零。
         */
        [[nodiscard]] auto QueueHighWatermark() const noexcept
            -> std::size_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->QueueHighWatermark();
            }
            return 0U;
        }

        /**
         * @brief 读取因队列失败而丢弃的审计记录数。
         * @return 丢弃的审计记录数；无后台状态时为零。
         */
        [[nodiscard]] auto TerminalFailures() const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->TerminalFailures();
            }
            return 0U;
        }

        /**
         * @brief 读取记录捕获或快照分配失败的累计次数。
         * @return 失败次数；无后台状态时为零。
         */
        [[nodiscard]] auto CaptureFailures() const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->CaptureFailures_.load(std::memory_order_relaxed);
            }
            return 0U;
        }

        /**
         * @brief 读取消息未成功渲染的累计次数。
         * @return 代次失效、sink 缺失或 worker 异常导致的未处理项数；无状态时为零。
         */
        [[nodiscard]] auto RenderFailures() const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->RenderFailures_.load(std::memory_order_relaxed);
            }
            return 0U;
        }

        /**
         * @brief 读取输出写入、刷新、清理或关闭失败的累计次数。
         * @return 失败次数；无后台状态时为零。
         */
        [[nodiscard]] auto SinkFailures() const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->SinkFailures_.load(std::memory_order_relaxed);
            }
            return 0U;
        }

        /**
         * @brief 读取成功完成 sink 写出的普通消息数。
         * @return 成功写出的消息数；无后台状态时为零，不保证 fsync。
         */
        [[nodiscard]] auto Written() const noexcept
            -> std::uint64_t
        {
            const auto State = SnapshotState();
            if (State)
            {
                return State->Written_.load(std::memory_order_relaxed);
            }
            return 0U;
        }

        /**
         * @brief 将队列高水位重置为当前占用槽位数。
         * @note 与后台消费并发时记录近似值；无后台状态时不操作。
         */
        auto ResetQueueHighWatermark() noexcept
            -> void
        {
            if (const auto State = SnapshotState())
            {
                State->ResetQueueHighWatermark();
            }
        }

    private:
        /**
         * @brief 校验设置并为指定状态准备一个未发布代次。
         * @param State 接收代次登记和路径 owner 的后台状态。
         * @param Settings 按值接收并交给新代次的候选配置。
         * @return 成功返回未发布 pin；校验、路径、门闩、容量或 sink 失败时返回分类错误。
         * @throws std::bad_alloc 分配代次资源失败时。
         */
        [[nodiscard]] static auto PrepareEpochForState(BackState& State, BackendSettings Settings)
            -> std::expected<Prism::Diagnose::RenderEpochPin, BackendError>;

        /**
         * @brief 校验初始化或代次配置的可接受范围。
         * @param Settings 调用期间借用的配置。
         * @return 合法时为空；字段或预算越界时返回 InvalidOptions。
         */
        [[nodiscard]] static auto Validate(const BackendSettings& Settings)
            -> std::optional<BackendError>;

        /**
         * @brief 比较会决定已安装 backend 是否相同的全部设置字段。
         * @param Left 调用期间借用的左配置。
         * @param Right 调用期间借用的右配置。
         * @return 所有相关字段都相同时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto SameSettings(const BackendSettings& Left,
                                               const BackendSettings& Right) noexcept
            -> bool;

        /**
         * @brief 分配进程内单调递增的控制 owner 标识。
         * @return 新分配的 owner 标识。
         */
        static auto NextOwnerId() noexcept
            -> std::uint64_t
        {
            static std::atomic<std::uint64_t> Next{1U};
            return Next.fetch_add(1U, std::memory_order_relaxed);
        }

        /**
         * @brief 取得进程范围内唯一活动 owner 的指针槽。
         * @return 生命周期覆盖进程的共享原子指针槽。
         */
        static auto OwnerSlot() noexcept
            -> std::atomic<const BackOwner*>&
        {
            static std::atomic<const BackOwner*> Owner{nullptr};
            return Owner;
        }

        /** @brief 仅当共享槽仍指向本对象时释放唯一 owner 资格。 */
        auto ReleaseOwner() noexcept
            -> void
        {
            const BackOwner* ExpectedOwner = this;
            (void)OwnerSlot().compare_exchange_strong(ExpectedOwner, nullptr, std::memory_order_acq_rel,
                                                      std::memory_order_acquire);
        }

        /**
         * @brief 取得后台状态的共享快照。
         * @return 当前状态句柄；安装前或关闭状态已取走时为空。
         */
        [[nodiscard]] auto SnapshotState() const noexcept
            -> std::shared_ptr<BackState>
        {
            return State_.load(std::memory_order_acquire);
        }

        /** @brief 进程内分配且对象生命周期内不变的控制 owner 标识。 */
        const std::uint64_t OwnerId_;

        /** @brief 安装 worker 后的后台共享状态；未安装或关闭状态取走时为空。 */
        std::atomic<std::shared_ptr<BackState>> State_{};

        /** @brief 最近一次 Shutdown 状态，用于状态取走后的重复回执。 */
        std::atomic<SubmissionStatus> LastShutdown_{SubmissionStatus::Stopped};
    };
}

#include <Prism/Foundation/Utility/Diagnose/Detail/BackPrep.hpp>
