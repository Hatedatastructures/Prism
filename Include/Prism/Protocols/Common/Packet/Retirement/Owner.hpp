/**
 * @file Owner.hpp
 * @brief Trojan/Vmess 包 Run 预约与承载链最终退休 owner。
 * @details 失败时保留资源和错误，允许退休重试。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Common/Packet/Relay/Contract.hpp>
#include <Prism/Protocols/Common/Packet/Relay/Pump.hpp>
#include <Prism/Protocols/Common/Packet/Retirement/Actions.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Protocols
{
    namespace Net = boost::asio;
    /** @brief 包退休流程使用的并发通知通道。 */
    using DatagramNotifications = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /**
     * @brief DatagramPump 的完整关闭、Drain 与失败保留 owner。
     * @tparam Wire 协议包收发适配类型。
     * @details 控制成功且运行与载体排空后归还预约。
     * @note 非原子状态与 pump 操作在固定 strand 上串行执行。
     */
    template <class Wire>
    class DatagramRetire final : public Prism::Contract::TransportAction,
                                 public Prism::Executor::ClosingResource,
                                 public std::enable_shared_from_this<DatagramRetire<Wire>>
    {
        /** @brief 包退休过程使用的类型化故障。 */
        using Failure = Prism::Fault::Failure;
        /** @brief 退休异步操作的成功或故障结果。 */
        using CompletionResult = std::expected<void, Failure>;
        /** @brief 当前线路的包中继泵。 */
        using Pump = DatagramPump<Wire>;
        /** @brief 串行调度退休操作的执行域。 */
        using Strand = Net::any_io_executor;
        /** @brief 退休动作的投递类别。 */
        using DeliveryKind = DatagramRetirementDetail::DeliveryKind;
        /** @brief 当前线路的退休动作投递命令。 */
        using Delivery = DatagramRetirementDetail::Delivery<Wire>;
        /** @brief 当前线路退休操作的完成回调。 */
        using Completion = DatagramRetirementDetail::Completion<Wire>;

        friend struct DatagramRetirementDetail::Delivery<Wire>;
        friend struct DatagramRetirementDetail::Completion<Wire>;

    public:
        /**
         * @brief 接管包收发适配器并创建退休状态。
         * @param Value 按值移交的协议收发适配器。
         * @param Options 按值移交的服务与观察配置。
         */
        DatagramRetire(Wire Value, DatagramRelayOptions Options)
            : Pump_(std::in_place, std::move(Value), std::move(Options)), Executor_(Pump_->Executor()),
              Strand_(Prism::Executor::MakeNewStrand(Executor_)),
              Reclaimer_(Prism::Executor::ExecutorReaper::Create(Strand_)),
              Storage_(Prism::Executor::IoContextOwner::Storage(Executor_)),
              RunActivity_(std::make_shared<Prism::Protocols::ProtocolAction>(Strand_)), Changed_(Strand_, 1)
        {
        }

        /**
         * @brief 禁止复制退休 owner。
         * @param 1 不支持复制的来源。
         */
        DatagramRetire(const DatagramRetire&) = delete;

        /**
         * @brief 禁止复制赋值退休 owner。
         * @param 1 不支持赋值的来源。
         * @return 该操作已禁用，不会返回。
         */
        auto operator=(const DatagramRetire&) -> DatagramRetire& = delete;

        /**
         * @brief 运行唯一包收发循环并请求退休。
         * @return 等待循环结束并返回结果；重复运行或收发失败时返回错误。
         * @note 循环结束不代表资源已经退休。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<CompletionResult>
        {
            return RunOwned(this->shared_from_this());
        }

        /** @brief 只提交托管取消动作；取消信号与 typed controls 在固定 strand 上发出。 */
        auto Cancel() noexcept
            -> void
        {
            Dispatch(DeliveryKind::Cancel, false);
        }

        /** @brief 请求最终关闭；实际资源释放只由串行退休状态确认。 */
        auto Close() noexcept
            -> void
        {
            Dispatch(DeliveryKind::Shutdown, false);
        }

        /** @brief 同步封止新的 Run admission，随后在固定 strand 通知状态 owner。 */
        auto Seal() noexcept
            -> void override
        {
            RunActivity_->Seal();
            Dispatch(DeliveryKind::Seal, false);
        }

        /**
         * @brief 获取运行和退休状态使用的串行执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Strand_;
        }

        /**
         * @brief 等待包资源退休。
         * @return 已退休时返回空结果；退休或调度失败时返回错误。
         * @note 调用前须安排收发循环结束或请求关闭。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<CompletionResult> override
        {
            return DrainOwned(this->shared_from_this());
        }

        /** @brief CloseStore 显式重试；同一 strand 合并并发退休请求。 */
        auto RequestRetirement()
            -> void override
        {
            Dispatch(DeliveryKind::Retry, true);
        }

        /**
         * @brief 查询包资源是否已退休。
         * @return 控制及各层排空条件满足并完成退休时返回 true，否则返回 false。
         * @note 层排空返回取消时，还须由该层确认已退休。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询回收执行器是否无法调度。
         * @return 无法调度返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !Reclaimer_->CanDispatch();
        }

    private:
        /**
         * @brief 保活 owner 并将运行状态机投递到其 strand。
         * @param Owner 运行期间共享持有的退休 owner。
         * @return 等待运行状态机结束；失败返回调度或运行错误。
         */
        [[nodiscard]] static auto RunOwned(std::shared_ptr<DatagramRetire> Owner)
            -> Net::awaitable<CompletionResult>;

        /**
         * @brief 在 owner 的 strand 上运行数据面并请求退休。
         * @param Owner 运行期间共享持有的退休 owner。
         * @return 等待运行结束；成功无值，失败返回记录的原因。
         */
        [[nodiscard]] static auto RunState(std::shared_ptr<DatagramRetire> Owner)
            -> Net::awaitable<CompletionResult>;

        /**
         * @brief 运行 pump 并将异常转换为失败值。
         * @return 等待 pump 结束；成功无值，失败返回数据面或异常原因。
         * @note 上层在子任务返回后确认退栈。
         */
        auto RunPump()
            -> Net::awaitable<CompletionResult>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            try
            {
                const auto Result = co_await Pump_->Run();
                if (!Result)
                {
                    co_return std::unexpected(Result.error());
                }
                co_return CompletionResult{};
            }
            catch (...)
            {
                const auto Error = DatagramFailure::FromException(std::current_exception());
                co_return std::unexpected(Error);
            }
        }

        /**
         * @brief 保活 owner 并将排空等待投递到其 strand。
         * @param Owner 等待期间共享持有的退休 owner。
         * @return 等待排空结束；成功无值，失败返回调度或退休错误。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<DatagramRetire> Owner)
            -> Net::awaitable<CompletionResult>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Executor = Owner->Strand_;
            if (Owner->Retired_.load(std::memory_order_acquire))
                co_return CompletionResult{};
            if (!Owner->Reclaimer_->CanDispatch())
            {
                const auto FailureValue = Owner->FirstFailure();
                Owner->RecordRetirementFailure(FailureValue);
                co_return std::unexpected(FailureValue);
            }
            auto Task = DrainState(Owner);
            co_return co_await Net::co_spawn(Executor, std::move(Task), Net::use_awaitable);
        }

        /**
         * @brief 在 strand 上等待退休状态变化。
         * @param Owner 等待期间共享持有的退休 owner。
         * @return 等待退休完成或失败，返回相应结果。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<DatagramRetire> Owner)
            -> Net::awaitable<CompletionResult>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            Owner->RunActivity_->Seal();
            for (;;)
            {
                if (Owner->Retired_.load(std::memory_order_acquire))
                {
                    Owner->Notify();
                    co_return CompletionResult{};
                }
                if (Owner->RetirementFailed_)
                {
                    Owner->Notify();
                    co_return std::unexpected(Owner->FirstFailure());
                }
                if (!Owner->Reclaimer_->CanDispatch())
                {
                    const Failure Error{Prism::Fault::Code::Blocked};
                    Owner->RecordRetirementFailure(Error);
                    co_return std::unexpected(Error);
                }
                boost::system::error_code Error;
                co_await Owner->Changed_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    const auto Recorded = Owner->Failure_.Load();
                    if (Recorded.Failed())
                        co_return std::unexpected(Recorded);
                    co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                }
            }
        }

        /**
         * @brief 按值交付外部生命周期动作；失败后保留整个 owner。
         * @param Kind 要投递的动作类别。
         * @param RetryControls 是否重试已提交的控制动作。
         */
        auto Dispatch(DeliveryKind Kind, bool RetryControls) noexcept
            -> void
        {
            if (Retired_.load(std::memory_order_acquire))
                return;
            try
            {
                auto Self = this->shared_from_this();
                Storage_->Retain(Self);
                const auto Result = Reclaimer_->Post(Delivery(std::move(Self), Kind, RetryControls));
                if (!Result)
                    RecordRetirementFailure(Result.error());
            }
            catch (...)
            {
                RecordRetirementFailure(DatagramFailure::FromException(std::current_exception()));
            }
        }

        /** @brief 只在固定 strand 封止准入；不提前关闭或完成在途 Run。 */
        auto SealOnStrand() noexcept
            -> void
        {
            RunActivity_->Seal();
            Notify();
        }

        /**
         * @brief 在固定 strand 请求退休；Run 未返回时保留待办请求。
         * @param RetryControls 是否重试已提交的控制动作。
         */
        auto RequestRetirementOnStrand(bool RetryControls)
            -> void
        {
            if (Retired_.load(std::memory_order_acquire))
                return;
            if (RetirementRunning_)
            {
                if (RetryControls)
                {
                    RetirementRequested_ = true;
                    RetryControlsRequested_ = true;
                }
                return;
            }
            RetirementRequested_ = true;
            RetryControlsRequested_ = RetryControlsRequested_ || RetryControls;
            StartRetirement();
        }

        /** @brief 同一 strand 合并正在进行与排队中的关闭/Drain 尝试。 */
        auto StartRetirement()
            -> void
        {
            if (Retired_.load(std::memory_order_acquire) || RetirementRunning_ || !RetirementRequested_ ||
                !RunDone_ || !RunTaskReturned_)
                return;
            const bool RetryControls = RetryControlsRequested_;
            RetirementRequested_ = false;
            RetryControlsRequested_ = false;
            RetirementFailed_ = false;
            RetirementRunning_ = true;
            try
            {
                auto Self = this->shared_from_this();
                Net::co_spawn(Strand_, RetireOnStrand(RetryControls),
                    Net::bind_executor(Strand_, Completion(std::move(Self))));
            }
            catch (...)
            {
                RetirementRunning_ = false;
                RecordRetirementFailure(DatagramFailure::FromException(std::current_exception()));
                Notify();
            }
        }

        /**
         * @brief 检查控制结果并排空载体活动，供完成处理器最终释放资源。
         * @param RetryControls 是否重新提交载体控制动作。
         * @return 等待本次退休尝试结束；成功无值，失败返回阻塞或排空错误。
         */
        [[nodiscard]] auto RetireOnStrand(bool RetryControls)
            -> Net::awaitable<CompletionResult>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (!RunDone_ || !RunTaskReturned_)
                co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
            if (!ControlsRequested_ || RetryControls)
            {
                ControlsRequested_ = true;
                ControlsAccepted_ = RequestControls(Cancelled_);
            }
            if (!ControlsAccepted_)
            {
                co_return std::unexpected(FirstFailure());
            }

            std::optional<Failure> First;
            if (Pump_->TransportActivities().empty())
                DatagramFailure::Preserve(First, Failure{Prism::Fault::Code::InvalidArgument});
            for (const auto& CarrierActivity : Pump_->TransportActivities())
            {
                if (!CarrierActivity)
                {
                    DatagramFailure::Preserve(First, Failure{Prism::Fault::Code::InvalidArgument});
                    continue;
                }
                try
                {
                    const auto Result = co_await CarrierActivity->Drain();
                    // 只有独立物理回执已成立时才接受取消；其余失败必须保留首因与 owner。
                    if (!Result &&
                        (Result.error().Code != Prism::Fault::Code::Canceled ||
                            !CarrierActivity->IsRetired()))
                    {
                        DatagramFailure::Preserve(First, Result.error());
                        Record(Result.error());
                    }
                }
                catch (...)
                {
                    const auto Error = DatagramFailure::FromException(std::current_exception());
                    DatagramFailure::Preserve(First, Error);
                    Record(Error);
                }
            }
            if (First)
            {
                co_return std::unexpected(*First);
            }
            co_return CompletionResult{};
        }

        /** @brief 仅在退休协程的完成 handler 返回成功后释放 Pump 和 Run Reservation。 */
        auto FinalizeRetirement() noexcept
            -> void
        {
            Pump_->CompleteTraffic(Failure_.Load());
            Pump_.reset();
            if (RunReservation_)
            {
                RunReservation_->Complete();
                RunReservation_.reset();
            }
            Retired_.store(true, std::memory_order_release);
        }

        /**
         * @brief 在固定 strand 上开始停机并保留资源。
         * @param CancelRun 是否取消运行中的数据面。
         * @note 不提前认定 Run 任务已退栈。
         */
        auto BeginShutdown(bool CancelRun) noexcept
            -> void
        {
            if (Retired_.load(std::memory_order_acquire) || !Pump_)
                return;
            RunActivity_->Seal();
            if (CancelRun && !Cancelled_)
            {
                Cancelled_ = true;
                Pump_->Stop(true);
            }
            else
            {
                Pump_->Stop(false);
            }
            Closed_ = true;
            Storage_->Retain(this->shared_from_this());
            if (!ControlsRequested_)
            {
                ControlsRequested_ = true;
                ControlsAccepted_ = RequestControls(Cancelled_);
            }
            if (!Started_)
            {
                RunDone_ = true;
                RunTaskReturned_ = true;
                Pump_->Report();
                RequestRetirementOnStrand(false);
            }
            Notify();
        }

        /**
         * @brief 提交控制动作并在失败时记录首因。
         * @param CancelRun 是否包含载体取消动作。
         * @return 控制均成功返回 true，否则返回 false。
         * @note 显式重试可重新提交控制。
         */
        [[nodiscard]] auto RequestControls(const bool CancelRun) noexcept
            -> bool
        {
            const auto Result = Pump_->RequestControls(CancelRun);
            if (Result)
                return true;
            Record(Result.error());
            return false;
        }

        /**
         * @brief 记录首个失败并保留 owner。
         * @param Error 待记录的失败；成功值被忽略。
         * @note 该首因不参与后续重试的成功判定。
         */
        auto Record(Failure Error) noexcept
            -> void
        {
            if (Error.Succeeded())
                return;
            (void)Failure_.TrySet(Error);
            Storage_->Retain(this->shared_from_this());
            Notify();
        }

        /**
         * @brief 记录阻塞退休的控制或执行域失败。
         * @param Error 失败原因；成功值会替换为 Blocked。
         * @note Run 业务失败不进入此状态。
         */
        auto RecordRetirementFailure(Failure Error) noexcept
            -> void
        {
            if (Error.Succeeded())
                Error = {Prism::Fault::Code::Blocked};
            RetirementFailed_ = true;
            Record(Error);
        }

        /**
         * @brief 获取已记录的失败或阻塞回退值。
         * @return 有首因时返回首因，否则返回 Blocked。
         */
        [[nodiscard]] auto FirstFailure() const noexcept
            -> Failure
        {
            const auto Value = Failure_.Load();
            if (Value.Failed())
            {
                return Value;
            }
            return Failure{Prism::Fault::Code::Blocked};
        }

        /** @brief 合并状态变更通知；容量为一时已有通知足以唤醒 waiter。 */
        auto Notify() noexcept
            -> void
        {
            (void)Changed_.try_send(boost::system::error_code{});
        }

        /** @brief 拥有的包转发器；退休完成后释放。 */
        std::optional<Pump> Pump_;
        /** @brief 根载体原执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 串行推进运行与退休状态的执行域。 */
        Strand Strand_;
        /** @brief 退休动作投递与回收执行器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 失败或待退休资源的保活存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief Run 准入和活动排空状态。 */
        std::shared_ptr<Prism::Protocols::ProtocolAction> RunActivity_;
        /** @brief 退休状态变化的合并通知通道。 */
        DatagramNotifications Changed_;
        /** @brief 当前 Run 活动预约。 */
        std::optional<Prism::Protocols::ProtocolAction::Reservation> RunReservation_;
        /** @brief 线程安全保存的首个失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 是否已确认资源退休。 */
        std::atomic<bool> Retired_{false};
        /** @brief 是否已开始处理唯一 Run。 */
        bool Started_{false};
        /** @brief 数据面运行是否结束或无须运行。 */
        bool RunDone_{false};
        /** @brief 数据面子任务是否已确认返回，或无需启动。 */
        bool RunTaskReturned_{false};
        /** @brief 是否已请求关闭。 */
        bool Closed_{false};
        /** @brief 是否已请求取消。 */
        bool Cancelled_{false};
        /** @brief 是否已提交载体控制动作。 */
        bool ControlsRequested_{false};
        /** @brief 载体控制动作是否已成功受理。 */
        bool ControlsAccepted_{false};
        /** @brief 退休尝试是否正在运行。 */
        bool RetirementRunning_{false};
        /** @brief 是否有待处理的退休请求。 */
        bool RetirementRequested_{false};
        /** @brief 下次退休是否需重试载体控制。 */
        bool RetryControlsRequested_{false};
        /** @brief 本轮退休是否因控制或执行域失败而受阻。 */
        bool RetirementFailed_{false};
    };
} // namespace Prism::Protocols

#include <Prism/Protocols/Common/Packet/Retirement/Run.hpp>
