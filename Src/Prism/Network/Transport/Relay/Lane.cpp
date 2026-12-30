/**
 * @file Lane.cpp
 * @brief 双向字节流中继泵的启动、取消协调与运行入口实现。
 */
#include <Prism/Network/Transport/Relay/Lane.hpp>

#include <Prism/Network/Transport/Relay/Lane/State.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>

#include <cstddef>
#include <exception>
#include <memory>
#include <thread>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        using Detail::AcquireBuffers;
        using Detail::FailureFromException;
        using Detail::FrameReceipt;
        using Detail::LaneState;
        using Detail::PumpInput;
        using Detail::PumpResources;
        using Detail::RunGenericPump;
        using Detail::RunTcpPump;
        using Detail::StartIdleTracking;
        using Detail::StopIdle;

        /** @brief 持有中继状态并在执行时请求取消。 */
        class CancelOwner final
        {
        public:
            /**
             * @brief 保存需要取消的中继状态。
             * @param Owner 执行取消前保活的中继状态。
             */
            explicit CancelOwner(std::shared_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /** @brief 标记调用方取消并请求生命周期取消。 */
            auto operator()() const noexcept
                -> void
            {
                Owner_->CallerCanceled = true;
                Owner_->Lifetime->Cancel();
            }

        private:
            /** @brief 等待执行取消时持有的中继状态。 */
            std::shared_ptr<LaneState> Owner_;
        };

        /** @brief 将父级取消请求转交中继状态。 */
        class ParentCancelHandler final
        {
        public:
            /**
             * @brief 保存父级取消请求的目标。
             * @param Owner 中继状态的弱引用。
             */
            explicit ParentCancelHandler(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /**
             * @brief 将父级取消请求派发到中继 worker。
             * @param Type 取消类型；none 不触发取消。
             */
            auto operator()(const Net::cancellation_type_t Type) const noexcept
                -> void
            {
                if (Type == Net::cancellation_type::none)
                    return;
                const auto Owner = Owner_.lock();
                if (!Owner)
                    return;
                try
                {
                    Net::dispatch(Owner->Worker, CancelOwner{Owner});
                }
                catch (...)
                {
                    try
                    {
                        Net::post(Owner->Worker, CancelOwner{Owner});
                    }
                    catch (...)
                    {
                        Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                        if (Owner->WorkerThread == std::this_thread::get_id())
                            CancelOwner{Owner}();
                    }
                }
            }

        private:
            /** @brief 避免取消槽延长中继状态寿命的弱引用。 */
            std::weak_ptr<LaneState> Owner_;
        };

        /** @brief 管理父级取消槽的处理器注册。 */
        class ParentCancellation final
        {
        public:
            /**
             * @brief 在已连接的父级取消槽中注册转交处理器。
             * @param Slot 父级协程的取消槽。
             * @param Owner 接收取消请求的中继状态。
             */
            ParentCancellation(Net::cancellation_slot Slot, const std::shared_ptr<LaneState>& Owner)
                : Slot_(Slot)
            {
                if (!Slot_.is_connected())
                    return;
                Slot_.assign(ParentCancelHandler{Owner});
            }

            /** @brief 清除已连接取消槽中的处理器。 */
            ~ParentCancellation()
            {
                if (Slot_.is_connected())
                    Slot_.clear();
            }

        private:
            /** @brief 保存注册处理器的父级取消槽。 */
            Net::cancellation_slot Slot_;
        };

        /** @brief 接收泵的完成结果并记录处理器返回。 */
        class PumpCompletion final
        {
        public:
            /**
             * @brief 登记方向泵的完成处理器。
             * @param Owner 泵运行期间持有的中继状态。
             * @param Direction 方向下标，须为 0 或 1。
             */
            PumpCompletion(std::shared_ptr<LaneState> Owner, const std::size_t Direction) noexcept
                : Owner_(std::move(Owner)), Direction_(Direction)
            {
                Owner_->HandlerStarted(Direction_);
            }

            /**
             * @brief 禁止复制泵完成处理器。
             * @param 1 不可复制的源处理器。
             */
            PumpCompletion(const PumpCompletion&) = delete;

            /**
             * @brief 禁止复制赋值泵完成处理器。
             * @param 1 不可复制的源处理器。
             * @return 此操作不可调用。
             */
            auto operator=(const PumpCompletion&) -> PumpCompletion& = delete;

            /**
             * @brief 移交处理器的中继状态和调用记录。
             * @param Other 被移动的源处理器。
             */
            PumpCompletion(PumpCompletion&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Direction_(Other.Direction_), Invoked_(Other.Invoked_)
            {
            }

            /** @brief 登记处理器是否调用及其退栈。 */
            ~PumpCompletion()
            {
                if (Owner_)
                    Owner_->HandlerReturned(Direction_, Invoked_);
            }

            /**
             * @brief 接收方向泵完成时的异常。
             * @param Error 泵交付的异常；非空时记录失败并请求取消。
             */
            auto operator()(const std::exception_ptr Error) noexcept
                -> void
            {
                Invoked_ = true;
                if (Error)
                    Owner_->Fail(Direction_, FailureFromException(Error));
            }

        private:
            /** @brief 完成处理器持有的中继状态。 */
            std::shared_ptr<LaneState> Owner_;
            /** @brief 完成处理器对应的方向下标。 */
            std::size_t Direction_;
            /** @brief 完成处理器是否实际执行。 */
            bool Invoked_{false};
        };

        /**
         * @brief 在对应执行器启动一个方向的泵协程。
         * @param Input 按值移交的方向状态、预约及缓冲。
         */
        auto LaunchPump(PumpInput Input)
            -> void
        {
            const auto Owner = Input.Owner;
            const auto Direction = Input.Direction;
            const auto Executor = Owner->Streams[Direction]->Executor();
            const auto IsTcp = dynamic_cast<TcpStream*>(Owner->Streams[Direction].get()) != nullptr &&
                dynamic_cast<TcpStream*>(Owner->Streams[1U - Direction].get()) != nullptr;
            auto Task = [&]() -> Net::awaitable<void>
            {
                if (IsTcp)
                {
                    return RunTcpPump(std::move(Input));
                }
                return RunGenericPump(std::move(Input));
            }();
            auto Completion = PumpCompletion(Owner, Direction);
            const auto Way = static_cast<ConnLifetime::Direction>(Direction);
            Net::co_spawn(Executor, std::move(Task),
                Net::bind_cancellation_slot(Owner->Lifetime->Slot(Way), std::move(Completion)));
        }

        /**
         * @brief 启动可运行的双向泵，并记录启动完成。
         * @param Owner 双向泵共享的中继状态。
         * @param Resources 按值移交的方向预约和可选缓冲。
         */
        auto LaunchPumps(const std::shared_ptr<LaneState>& Owner, PumpResources Resources) noexcept
            -> void
        {
            try
            {
                LaunchPump(PumpInput{Owner, 0U, FrameReceipt(*Owner, 0U), std::move(Resources.FirstGuard),
                    std::move(Resources.FirstBuffer)});
                if (!Owner->Lifetime->IsCanceled())
                {
                    LaunchPump(PumpInput{Owner, 1U, FrameReceipt(*Owner, 1U),
                        std::move(Resources.SecondGuard), std::move(Resources.SecondBuffer)});
                }
            }
            catch (...)
            {
                Owner->RecordFailure(FailureFromException(std::current_exception()));
                Owner->Lifetime->Cancel();
            }
            Owner->LaunchFinished();
        }

        /**
         * @brief 准备启动双向泵的异步操作。
         * @param Owner 双向泵共享的中继状态。
         * @param Resources 按值移交的方向预约和可选缓冲。
         * @return 可等待的延迟操作；两方向泵帧和完成处理器退出后交付完成。
         */
        [[nodiscard]] auto RunPumps(std::shared_ptr<LaneState> Owner, PumpResources Resources)
        {
            auto Token = Net::deferred;
            return Net::async_initiate<decltype(Token), void()>(
                [Owner = std::move(Owner), Resources = std::move(Resources)](auto Handler) mutable noexcept
                {
                    Owner->InstallCompletion(std::move(Handler));
                    LaunchPumps(Owner, std::move(Resources));
                },
                Token);
        }

        /**
         * @brief 在 worker 上运行双向中继并按状态等待生命周期排空。
         * @param Owner 按值持有的中继状态和资源。
         * @return 等待后交付各方向字节数及记录的失败。
         */
        [[nodiscard]] auto RunOnWorker(const std::shared_ptr<LaneState> Owner)
            -> Net::awaitable<RelayLaneResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            std::exception_ptr Error;
            try
            {
                ParentCancellation Parent(Cancellation.slot(), Owner);
                if (!!Cancellation.cancelled())
                {
                    Owner->RecordFailure({Prism::Fault::Code::Canceled});
                }
                else
                {
                    if (Owner->NeedsTick())
                    {
                        StartIdleTracking(Owner);
                    }
                    auto FirstGuard = Owner->Directions->TakeFirst();
                    auto SecondGuard = Owner->Directions->TakeSecond();
                    if (!FirstGuard || !SecondGuard)
                    {
                        Owner->RecordFailure({Prism::Fault::Code::Canceled});
                    }
                    else
                    {
                        PumpResources Resources{std::move(*FirstGuard), std::move(*SecondGuard), {}, {}};
                        const bool IsTcp = dynamic_cast<TcpStream*>(Owner->Streams[0].get()) != nullptr &&
                            dynamic_cast<TcpStream*>(Owner->Streams[1].get()) != nullptr;
                        bool Ready = true;
                        if (!IsTcp)
                        {
                            auto Size = BufferPool::SizeClass::Block;
                            if (Owner->BufferSize <= BufferPool::SmallSize)
                            {
                                Size = BufferPool::SizeClass::Small;
                            }
                            auto Buffers = AcquireBuffers(Owner->Buffers, Size);
                            if (!Buffers && Size == BufferPool::SizeClass::Block &&
                                Buffers.error().Code == Prism::Fault::Code::ResourceUnavailable)
                                Buffers = AcquireBuffers(Owner->Buffers, BufferPool::SizeClass::Small);
                            if (!Buffers)
                            {
                                Owner->RecordFailure(Buffers.error());
                                Ready = false;
                            }
                            else
                            {
                                Resources.FirstBuffer.emplace(std::move((*Buffers)[0]));
                                Resources.SecondBuffer.emplace(std::move((*Buffers)[1]));
                            }
                        }
                        if (Ready)
                            co_await RunPumps(Owner, std::move(Resources));
                    }
                }
            }
            catch (...)
            {
                Error = std::current_exception();
                Owner->Lifetime->Cancel();
            }
            StopIdle(*Owner);
            if (Error)
                Owner->RecordFailure(FailureFromException(Error));
            Owner->Directions.reset();
            bool DrainReady = false;
            const auto Draining = Owner->Lifetime->BeginDrain();
            if (!Draining)
                Owner->RecordFailure(Draining.error());
            else if (*Draining)
            {
                co_await Owner->Lifetime->WaitForIdle();
                DrainReady = true;
            }
            else
                DrainReady = true;
            Owner->RecordFailure(Owner->Lifetime->CancellationFailure());
            if (Owner->CallerCanceled)
                Owner->RecordFailure({Prism::Fault::Code::Canceled});
            Owner->FlushTraffic(0U);
            Owner->FlushTraffic(1U);
            if (Owner->Output.Failure.Succeeded() &&
                (Owner->ReadTotal[0] != Owner->Output.Total[0] ||
                    Owner->ReadTotal[1] != Owner->Output.Total[1]))
            {
                Owner->RecordFailure({Prism::Fault::Code::IoError});
            }
            if (DrainReady)
            {
                Owner->ReleaseUnusedBuffers();
                Owner->CloseStreams();
            }
            co_return Owner->Output;
        }

        /**
         * @brief 检查中继输入是否包含匹配的双向资源。
         * @param Input 待检查的两条流、缓冲池和生命周期预约。
         * @return 所需资源均存在且方向预约属于该生命周期时为 true，否则为 false。
         */
        [[nodiscard]] auto HasValidOwnership(const RelayLaneInput& Input) noexcept
            -> bool
        {
            return Input.First && Input.Second && Input.Buffers && Input.Lifetime && Input.Directions &&
                Input.Directions->IsFor(*Input.Lifetime);
        }

        /**
         * @brief 拒绝中继输入并释放已接管的方向预约和流。
         * @param[in,out] Input 待释放的中继输入。
         * @param Failure 返回给调用方的失败。
         * @param Executor 当前执行器；与生命周期匹配时请求取消。
         * @return 带指定失败的中继结果。
         */
        [[nodiscard]] auto RejectInput(RelayLaneInput& Input, const Prism::Fault::Failure Failure,
            const Net::any_io_executor& Executor) noexcept
            -> RelayLaneResult
        {
            if (Input.Lifetime && Input.Lifetime->Executor() == Executor)
                Input.Lifetime->Cancel();
            Input.Directions.reset();
            Input.First.reset();
            Input.Second.reset();
            return RelayLaneResult{.Failure = Failure};
        }
    } // namespace

    auto RelayLane::Run(RelayLaneInput Input)
        -> Net::awaitable<RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto Executor = co_await Net::this_coro::executor;
        if (!!Cancellation.cancelled())
            co_return RejectInput(Input, {Prism::Fault::Code::Canceled}, Executor);
        co_await Net::this_coro::reset_cancellation_state(Net::enable_total_cancellation());
        if (!HasValidOwnership(Input))
            co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
        if (Input.BufferSize < 2U || Input.BufferSize > RelayLaneInput::MaxBufferSize)
            co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
        std::shared_ptr<LaneState> Owner;
        try
        {
            if (Input.First->Executor() != Executor || Input.Second->Executor() != Executor ||
                Input.Lifetime->Executor() != Executor)
                co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
            Owner = std::make_shared<LaneState>(std::move(Input), Executor);
        }
        catch (...)
        {
            co_return RejectInput(Input, FailureFromException(std::current_exception()), Executor);
        }
        co_return co_await RunOnWorker(std::move(Owner));
    }
} // namespace Prism::Transport
