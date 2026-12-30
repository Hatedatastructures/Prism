/**
 * @file State.cpp
 * @brief 双向中继共享状态、缓冲预约与粗粒度空闲超时轮实现。
 */
#include <Prism/Network/Transport/Relay/Lane/State.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>

#include <cstdint>
#include <system_error>
#include <vector>

namespace Prism::Transport::Detail
{
    namespace
    {
        /**
         * @brief 按尚需读取的方向数预约同一大小的初始缓冲。
         * @param Input 借用方向及持有预约的中继状态。
         * @param Size 本轮申请的大小类别。
         * @return 全部预约成功时返回成功，失败时归还本轮租约并返回申请错误。
         */
        [[nodiscard]] auto ReserveTcpBuffers(const PumpInput& Input, const BufferPool::SizeClass Size) noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            auto& Owner = *Input.Owner;
            if (Owner.SingleTcpDirection_)
            {
                auto Buffer = Owner.Buffers.Acquire(Size);
                if (!Buffer)
                {
                    return std::unexpected(Buffer.error());
                }
                Owner.InitialBuffers[Input.Direction].emplace(std::move(*Buffer));
                return {};
            }
            auto Buffers = AcquireBuffers(Owner.Buffers, Size);
            if (!Buffers)
            {
                return std::unexpected(Buffers.error());
            }
            Owner.InitialBuffers[0].emplace(std::move((*Buffers)[0]));
            Owner.InitialBuffers[1].emplace(std::move((*Buffers)[1]));
            return {};
        }

        /**
         * @brief 按最近活动时间安排空闲计时器。
         * @param Owner 持有计时器和超时配置的中继状态。
         */
        auto ArmIdle(const std::shared_ptr<LaneState>& Owner)
            -> void;

        /** @brief 在空闲计时完成时处理中继状态。 */
        class IdleCompletion final
        {
        public:
            /**
             * @brief 保存空闲计时器所属的中继状态。
             * @param Owner 中继状态的弱引用。
             */
            explicit IdleCompletion(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /**
             * @brief 处理超时、计时器失败或重新安排计时。
             * @param Error 计时器完成时的原生错误。
             */
            auto operator()(const boost::system::error_code Error)
                -> void
            {
                const auto Owner = Owner_.lock();
                if (!Owner || Owner->IdleStopped || Error == Net::error::operation_aborted)
                    return;
                if (Error)
                {
                    Owner->Fail(0, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    return;
                }
                if (Owner->OnTick(std::chrono::steady_clock::now()))
                {
                    Owner->Fail(0, {Prism::Fault::Code::Timeout});
                    return;
                }
                try
                {
                    ArmIdle(Owner);
                }
                catch (...)
                {
                    Owner->Fail(0, FailureFromException(std::current_exception()));
                }
            }

        private:
            /** @brief 避免计时器回调延长中继状态寿命的弱引用。 */
            std::weak_ptr<LaneState> Owner_;
        };

        /** @brief 每工作线程共享粗粒度空闲超时轮（IdleTimeout >= 1000ms 时替代每连接 steady_timer）。 */
        struct CoarseIdleWheel final
        {
            /** @brief 当前绑定的执行上下文身份标识。 */
            std::uintptr_t ContextTag{0U};
            /** @brief 工作线程共用的周期定时器。 */
            std::optional<Net::steady_timer> Timer;
            /** @brief 已登记的活跃中继弱引用表。 */
            std::vector<std::weak_ptr<LaneState>> Lanes;
            /** @brief 当前仍登记在轮上的活跃连接数。 */
            std::size_t ActiveCount{0U};
            /** @brief 共享周期定时器是否已启动。 */
            bool Armed{false};

            /** @brief 安排下一次 500 毫秒空闲轮检查。 */
            auto ScheduleTick()
                -> void
            {
                if (!Timer || !Armed)
                    return;
                Timer->expires_after(std::chrono::milliseconds(500));
                Timer->async_wait([this](const boost::system::error_code& Error) noexcept
                    {
                        if (!Error && Armed)
                        {
                            Tick();
                        }
                    });
            }

            /** @brief 复用空闲检查遍历，按工作线程定时刷新仍在转发的连接。 */
            auto Tick()
                -> void
            {
                const auto Now = std::chrono::steady_clock::now();
                std::size_t WriteIdx = 0U;
                for (std::size_t ReadIdx = 0U; ReadIdx < Lanes.size(); ++ReadIdx)
                {
                    auto Owner = Lanes[ReadIdx].lock();
                    if (!Owner || Owner->IdleStopped)
                    {
                        continue;
                    }
                    if (Owner->OnTick(Now))
                    {
                        Owner->Fail(0, {Prism::Fault::Code::Timeout});
                        continue;
                    }
                    if (WriteIdx != ReadIdx)
                    {
                        Lanes[WriteIdx] = std::move(Lanes[ReadIdx]);
                    }
                    ++WriteIdx;
                }
                Lanes.resize(WriteIdx);
                if (ActiveCount == 0U && Lanes.empty())
                {
                    Armed = false;
                    Timer.reset();
                    return;
                }
                ScheduleTick();
            }

            /**
             * @brief 将中继状态登记到当前工作线程的共享超时轮。
             * @param Executor 驱动共享定时器的执行器。
             * @param Owner 需要周期检查的中继状态。
             * @return 登记成功返回 true；执行上下文切换且仍有活跃连接时返回 false。
             */
            [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
                const std::shared_ptr<LaneState>& Owner)
                -> bool
            {
                const auto Tag = reinterpret_cast<std::uintptr_t>(&Executor.context());
                if (ContextTag != Tag)
                {
                    if (ActiveCount != 0U)
                        return false;
                    Armed = false;
                    Timer.reset();
                    Lanes.clear();
                    ContextTag = Tag;
                }
                Lanes.push_back(Owner);
                ++ActiveCount;
                if (!Armed)
                {
                    Timer.emplace(Executor);
                    Armed = true;
                    ScheduleTick();
                }
                return true;
            }

            /** @brief 减少活跃计数并在归零时释放共享定时器。 */
            auto Unregister() noexcept
                -> void
            {
                if (ActiveCount == 0U)
                    return;
                --ActiveCount;
                if (ActiveCount == 0U)
                {
                    Armed = false;
                    Lanes.clear();
                    Timer.reset();
                }
            }
        };

        thread_local CoarseIdleWheel ThreadIdleWheel{};

        auto ArmIdle(const std::shared_ptr<LaneState>& Owner)
            -> void
        {
            auto Next = Owner->LastActivity + Owner->IdleTimeout;
            if (Owner->Observation.Sink)
            {
                const auto Progress = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                if (Owner->IdleTimeout.count() <= 0 || Progress < Next)
                {
                    Next = Progress;
                }
            }
            Owner->Idle->expires_at(Next);
            Owner->Idle->async_wait(IdleCompletion{Owner});
        }
    } // namespace

    auto FailureFromException(const std::exception_ptr Error) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(Error);
    }

    LaneState::LaneState(RelayLaneInput Input, Net::any_io_executor Executor)
        : Streams{std::move(Input.First), std::move(Input.Second)}, Buffers(*Input.Buffers),
          BufferSize(Input.BufferSize), Observation(std::move(Input.Observation)),
          FirstTransfer(std::move(Input.FirstTransfer)), IdleTimeout(Input.IdleTimeout),
          Worker(std::move(Executor)), WorkerThread(std::this_thread::get_id()),
          Lifetime(std::move(Input.Lifetime)), Directions(std::move(Input.Directions))
    {
    }

    auto LaneState::Record(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            return;
        if (Output.DirectionFailure[Direction].Succeeded())
            Output.DirectionFailure[Direction] = Failure;
        RecordFailure(Failure);
    }

    auto LaneState::RecordFailure(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            return;
        if (Output.Failure.Succeeded() || Output.Failure.Code == Prism::Fault::Code::Canceled)
            Output.Failure = Failure;
    }

    auto LaneState::Fail(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        Record(Direction, Failure);
        Lifetime->Cancel();
    }

    auto LaneState::RecordWrite(const std::size_t Direction, const std::size_t Bytes) noexcept
        -> void
    {
        Output.Total[Direction] += Bytes;
        if (Bytes == 0)
            return;
        if (IdleTimeout.count() > 0)
            ActivitySeen = true;
        if (FirstTransfer && !FirstTransferReported[Direction])
        {
            FirstTransferReported[Direction] = true;
            FirstTransfer(Direction);
        }
        if (Observation.Sink)
        {
            PendingTraffic[Direction] += Bytes;
            if (PendingTraffic[Direction] >= TrafficBatchSize)
                FlushTraffic(Direction);
        }
    }

    auto LaneState::RecordRead(const std::size_t Direction, const std::size_t Bytes) noexcept
        -> void
    {
        ReadTotal[Direction] += Bytes;
    }

    auto LaneState::NeedsTick() const noexcept
        -> bool
    {
        return IdleTimeout.count() > 0 || Observation.Sink;
    }

    auto LaneState::CanShareTick() const noexcept
        -> bool
    {
        return IdleTimeout.count() <= 0 || IdleTimeout >= std::chrono::milliseconds(1000);
    }

    auto LaneState::OnTick(const std::chrono::steady_clock::time_point Now) noexcept
        -> bool
    {
        Observation.PublishProgress(PendingTraffic);
        if (IdleTimeout.count() <= 0)
        {
            return false;
        }
        if (std::exchange(ActivitySeen, false))
        {
            LastActivity = Now;
        }
        return Now >= LastActivity + IdleTimeout;
    }

    auto LaneState::FlushTraffic(const std::size_t Direction) noexcept
        -> void
    {
        const auto Bytes = std::exchange(PendingTraffic[Direction], 0U);
        if (Bytes == 0U || !Observation.Sink)
            return;
        auto Way = Prism::Foundation::TrafficObservation::Direction::Download;
        if (Direction == 0)
        {
            Way = Prism::Foundation::TrafficObservation::Direction::Upload;
        }
        Observation.Transfer(Bytes, Way);
    }

    auto LaneState::CloseStreams() noexcept
        -> void
    {
        Streams[0].reset();
        Streams[1].reset();
    }

    auto LaneState::ReleaseUnusedBuffers() noexcept
        -> void
    {
        for (auto& Buffer : InitialBuffers)
            Buffer.reset();
    }

    auto LaneState::EndEmptyTcpDirection() noexcept
        -> void
    {
        // 探测 EOF 期间反向泵可能为本方向预留了缓冲，已领用的租约仍由泵持有。
        ReleaseUnusedBuffers();
        SingleTcpDirection_ = true;
    }

    auto LaneState::FrameStarted(const std::size_t Direction) noexcept
        -> void
    {
        Pumps_[Direction].FrameReturned = false;
    }

    auto LaneState::FrameReturned(const std::size_t Direction) noexcept
        -> void
    {
        Pumps_[Direction].FrameReturned = true;
        QueueCompletion(true);
    }

    auto LaneState::HandlerStarted(const std::size_t Direction) noexcept
        -> void
    {
        Pumps_[Direction].HandlerReturned = false;
        Pumps_[Direction].HandlerInvoked = false;
    }

    auto LaneState::HandlerReturned(const std::size_t Direction, const bool Invoked) noexcept
        -> void
    {
        auto& Status = Pumps_[Direction];
        Status.HandlerReturned = true;
        Status.HandlerInvoked = Invoked;
        if (!Invoked && !Launching_)
        {
            RecordFailure({Prism::Fault::Code::IoError});
            Lifetime->Cancel();
        }
        QueueCompletion(true);
    }

    auto LaneState::LaunchFinished() noexcept
        -> void
    {
        Launching_ = false;
        for (const auto& Status : Pumps_)
        {
            if (Status.HandlerReturned && !Status.HandlerInvoked)
            {
                RecordFailure({Prism::Fault::Code::IoError});
                Lifetime->Cancel();
            }
        }
        QueueCompletion(false);
    }

    auto LaneState::PumpsReturned() const noexcept
        -> bool
    {
        for (const auto& Status : Pumps_)
        {
            if (!Status.FrameReturned || !Status.HandlerReturned)
                return false;
        }
        return true;
    }

    auto LaneState::QueueCompletion(const bool AllowInline) noexcept
        -> void
    {
        if (Launching_ || CompletionPosted_ || !Completion_ || !PumpsReturned())
            return;
        const auto Complete = [Owner = shared_from_this()]
        {
            Owner->CompletionPosted_ = false;
            const auto Completion = std::exchange(Owner->Completion_, nullptr);
            if (Completion)
                Completion(Owner->CompletionStorage_);
        };
        CompletionPosted_ = true;
        try
        {
            // 已在工作线程上且处于启动完成后路径时使用 dispatch 内联完成，省去每连接关闭 1 次额外 IOCP post。
            if (AllowInline && WorkerThread == std::this_thread::get_id())
                Net::dispatch(Worker, Complete);
            else
                Net::post(Worker, Complete);
        }
        catch (...)
        {
            RecordFailure(FailureFromException(std::current_exception()));
            Lifetime->Cancel();
            // QueueCompletion 只由 worker executor 上的 frame/handler 退出触发。
            // post 分配失败时用 dispatch 先尝试同域内联恢复；最后的直接调用
            // 保证 RunPumps 不会因没有后续事件而永久悬挂。
            try
            {
                Net::dispatch(Worker, Complete);
            }
            catch (...)
            {
                CompletionPosted_ = false;
                RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                Lifetime->Cancel();
                if (WorkerThread == std::this_thread::get_id())
                    Complete();
            }
        }
    }

    FrameReceipt::FrameReceipt(LaneState& Owner, const std::size_t Direction) noexcept
        : Owner_(&Owner), Direction_(Direction)
    {
        Owner_->FrameStarted(Direction_);
    }

    FrameReceipt::FrameReceipt(FrameReceipt&& Other) noexcept
        : Owner_(std::exchange(Other.Owner_, nullptr)), Direction_(Other.Direction_)
    {
    }

    FrameReceipt::~FrameReceipt()
    {
        if (Owner_)
            Owner_->FrameReturned(Direction_);
    }

    auto AcquireBuffers(BufferPool& Pool, const BufferPool::SizeClass Size) noexcept
        -> std::expected<std::array<BufferLease, 2>, Prism::Fault::Failure>
    {
        auto First = Pool.Acquire(Size);
        if (!First)
            return std::unexpected(First.error());
        auto Second = Pool.Acquire(Size);
        if (!Second)
            return std::unexpected(Second.error());
        return std::array<BufferLease, 2>{std::move(*First), std::move(*Second)};
    }

    auto PrepareInitialTcpBuffers(const PumpInput& Input) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto& Owner = *Input.Owner;
        if (Owner.InitialBuffers[Input.Direction])
        {
            return {};
        }
        if (Owner.BufferSize > BufferPool::SmallSize)
        {
            const auto Result = ReserveTcpBuffers(Input, BufferPool::SizeClass::Block);
            if (Result)
            {
                return {};
            }
            if (Result.error().Code != Prism::Fault::Code::ResourceUnavailable)
            {
                return Result;
            }
        }
        return ReserveTcpBuffers(Input, BufferPool::SizeClass::Small);
    }

    auto StartIdleTracking(const std::shared_ptr<LaneState>& Owner)
        -> void
    {
        Owner->LastActivity = std::chrono::steady_clock::now();
        if (Owner->CanShareTick() && ThreadIdleWheel.Register(Owner->Streams[0]->Executor(), Owner))
        {
            Owner->UsesCoarseIdleWheel = true;
            return;
        }
        Owner->Idle.emplace(Owner->Streams[0]->Executor());
        ArmIdle(Owner);
    }

    auto StopIdle(LaneState& Owner) noexcept
        -> void
    {
        Owner.IdleStopped = true;
        if (std::exchange(Owner.UsesCoarseIdleWheel, false))
        {
            ThreadIdleWheel.Unregister();
            return;
        }
        if (Owner.Idle)
        {
            try
            {
                (void)Owner.Idle->cancel();
            }
            catch (...)
            {
                Owner.RecordFailure(FailureFromException(std::current_exception()));
            }
        }
    }
} // namespace Prism::Transport::Detail
