/**
 * @file Retirement.hpp
 * @brief Trojan、VLESS 与 VMess provider binding 的真实 session owner。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/Provider/Attempt.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/SessionResult.hpp>
#include <Prism/Protocols/Common/Provider/Root.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Protocols
{
    namespace Net = boost::asio;
    /** @brief provider 退休排空操作的完成结果。 */
    using ProviderRetirementResult = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 一个已开始的协议接入及已发布根 owner 的同一失败退休票据。
     * @tparam Material 会话持有的协议材料类型。
     * @details 业务错误、排空错误与物理退休分别记录。
     * @note 须由 shared_ptr 持有；未退休资源由关闭存储保留并在原执行域重试。
     */
    template <class Material>
    class ProviderRetire final : public Prism::Executor::ClosingResource,
                                 public ProviderRoot,
                                 public Prism::Contract::Ingress::SessionRetirementOwner,
                                 public std::enable_shared_from_this<ProviderRetire<Material>>
    {
    public:
        /** @brief 共享持有本退休票据的指针。 */
        using Pointer = std::shared_ptr<ProviderRetire>;

        /**
         * @brief 创建持有入站载体、协议材料和代次租约的票据。
         * @param Inbound 非空入站载体的共享句柄。
         * @param MaterialValue 协议材料的共享句柄。
         * @param UseLease 移交的代次使用租约。
         */
        ProviderRetire(Prism::SharedIoTransport Inbound, std::shared_ptr<const Material> MaterialValue,
            Prism::Foundation::GenerationUseLease UseLease)
            : Resources_(Inbound), Material_(std::move(MaterialValue)), UseLease_(std::move(UseLease)),
              Executor_(Inbound->Executor()), Context_(Prism::Executor::IoContextOwner::Find(Executor_)),
              Storage_(Prism::Executor::IoContextOwner::Storage(Executor_)),
              Reclaimer_(Prism::Executor::ExecutorReaper::Create(Prism::Executor::MakeNewStrand(Executor_)))
        {
        }

        /**
         * @brief 禁止复制会话退休票据。
         * @param 1 不可复制的票据。
         */
        ProviderRetire(const ProviderRetire&) = delete;

        /**
         * @brief 禁止复制赋值会话退休票据。
         * @param 1 不可复制的票据。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const ProviderRetire&) -> ProviderRetire& = delete;

        /**
         * @brief 登记握手后产生的载体。
         * @param Transport 要登记的非空载体；重复登记同一载体不增加槽位。
         * @return 登记成功返回空结果；载体为空或槽位不足时返回错误。
         * @note 调用方须串行登记载体。
         * @note 并发关闭时会请求关闭新登记载体，登记成功不代表关闭完成。
         */
        [[nodiscard]] auto Track(const Prism::SharedIoTransport& Transport)
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Transport)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            const auto Tracked = Resources_.Track(Transport);
            if (!Tracked)
                return std::unexpected(Tracked.error());
            if (CloseRequested_.load(std::memory_order_acquire))
            {
                RecordDrainAttemptFailure(Resources_.CloseTransport(Transport, true));
            }
            return {};
        }

        /**
         * @brief 保存握手完成的数据面及其根资源。
         * @param Plane 待发布的数据面；本方法持有所需的共享句柄。
         * @return 载体登记成功返回空结果，否则返回登记错误。
         */
        [[nodiscard]] auto Publish(const Prism::Contract::ProtocolDataPlane& Plane)
            -> std::expected<void, Prism::Fault::Failure>
        {
            const auto Transport = Plane.Transport();
            const auto Tracked = Track(Transport);
            if (!Tracked)
            {
                return std::unexpected(Tracked.error());
            }
            RootSlot_->Transport = Transport;
            if (const auto* Datagram = Plane.Datagram())
            {
                RootSlot_->Datagram = Datagram->Session;
            }
            if (const auto* Mux = Plane.Mux())
            {
                RootSlot_->Mux = Mux->Session;
            }
            Root_.store(RootSlot_, std::memory_order_release);
            if (CloseRequested_.load(std::memory_order_acquire))
            {
                Resources_.CloseRootOnly(Root_.load(std::memory_order_acquire));
            }
            return {};
        }

        /**
         * @brief 记录完整首因；Native 不与任何 cleanup failure 拼接。
         * @param Failure 要记录的会话失败。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (Failure.Failed())
            {
                (void)Failure_.TrySet(std::move(Failure));
            }
        }

        /**
         * @brief 查询本次接入/协议运行首因；不表示绑定关闭或物理退休失败。
         * @return 已记录的首个失败；没有失败时返回成功值。
         */
        [[nodiscard]] auto SessionFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return Failure_.Load();
        }

        /**
         * @brief 只记录关闭、排空或 executor 退休本身的失败。
         * @param Failure 要记录的排空失败；成功、取消和 WouldBlock 不记录。
         */
        auto RecordDrainFailure(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (!Failure.Failed() || Failure.Code == Prism::Fault::Code::Canceled ||
                Failure.Code == Prism::Fault::Code::WouldBlock)
            {
                return;
            }
            (void)DrainFailure_.TrySet(std::move(Failure));
        }

        /**
         * @brief 取消 attempt 可重试；最终退休回执决定是否可作为正常 close。
         * @param Failure 本轮排空尝试的失败。
         */
        auto RecordDrainAttemptFailure(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            RecordDrainFailure(std::move(Failure));
        }

        /**
         * @brief 绑定唯一 generation-use lease；只在协议 I/O 前调用一次。
         * @param Lease 按值移交的代次使用租约。
         */
        auto SetUseLease(Prism::Foundation::GenerationUseLease Lease) noexcept
            -> void
        {
            UseLease_ = std::move(Lease);
        }

        /**
         * @brief 接管多路复用根的代次使用租约。
         * @param Lease 移交给票据、根退休后归还的租约。
         */
        auto AttachMuxRootGenerationLease(Prism::Foundation::GenerationUseLease&& Lease) noexcept
            -> void override
        {
            RootGenerationUseLease_ = std::move(Lease);
        }

        /** @brief 根物理退休后才归还票据的接入使用租约，保持 root 存活期间双计数。 */
        auto OnMuxRootRetired() noexcept
            -> void override
        {
            // 票据在 root 存活期间同时记录 owner 槽；退休通知必须清掉唯一 session 强引用，
            // 否则 registry 节点释放后 root 仍被票据保活，Active() 永远看不到真实归零。
            ProviderRoot::OnMuxRootRetired();
            RootGenerationUseLease_ = {};
            UseLease_ = {};
        }

        /** @brief Accept 返回前标记握手与发布代码已退栈。 */
        auto FinishAccept() noexcept
            -> void
        {
            AcceptFinished_.store(true, std::memory_order_release);
        }

        /** @brief binding owner 请求关闭；只有 AcceptAttempt 终态后才安排退休。 */
        auto RequestOwnerRetirement() noexcept
            -> void
        {
            const auto Ready = DrainCoordinator_.SignalOwnerClose();
            if (Ready)
                RequestRetirement();
        }

        /** @brief 协议完成发布或显式 drain 后标记 AcceptAttempt 终态。 */
        auto CompleteAcceptAttempt() noexcept
            -> void
        {
            const auto Ready = DrainCoordinator_.SignalAcceptAttemptComplete();
            if (Ready)
                RequestRetirement();
        }

        /** @brief 任意线程请求协议根和 tracked carriers 关闭；不等待或清除实物。 */
        auto RequestClose() noexcept
            -> void
        {
            CloseRequested_.store(true, std::memory_order_release);
            const auto Root = Root_.load(std::memory_order_acquire);
            RecordDrainAttemptFailure(Resources_.Close(Root));
        }

        /** @brief 将未完成实物保留到同一个 CloseStore，供拥有者继续排空。 */
        auto RetainForOwnerRetry() noexcept
            -> void
        {
            if (!Retired_.load(std::memory_order_acquire))
            {
                Storage_->Retain(this->shared_from_this());
            }
        }

        /** @brief 未完成时把同一票据交给原 executor 的 CloseStore 重试。 */
        auto RetainAndRetry() noexcept
            -> void
        {
            Storage_->Retain(this->shared_from_this());
            RequestRetirement();
        }

        /** @brief 原 executor 重试入口；一次失败不会在协程内无界循环。 */
        auto RequestRetirement() noexcept
            -> void override
        {
            if (Retired_.load(std::memory_order_acquire))
                return;
            auto State = RetrySchedule_.load(std::memory_order_acquire);
            for (;;)
            {
                if (Retired_.load(std::memory_order_acquire))
                    return;
                const bool AlreadyScheduled = (State & RetryScheduledFlag) != 0U;
                const auto Desired = [AlreadyScheduled, State]
                {
                    if (AlreadyScheduled)
                    {
                        return static_cast<std::uint8_t>(State | RetryRequestedFlag);
                    }
                    return RetryScheduledFlag;
                }();
                if (Desired == State)
                    return;
                if (RetrySchedule_.compare_exchange_weak(State, Desired, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    if (!AlreadyScheduled)
                        PostRetryCommand();
                    return;
                }
            }
        }

        /**
         * @brief 查询票据持有的资源是否已退休。
         * @return 已释放资源并发布退休状态时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询关闭和真实排空过程的首个完整错误，不包含握手业务拒绝。
         * @return 已记录的排空错误；没有错误时返回成功值。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return DrainFailure_.Load();
        }

        /**
         * @brief 查询退休任务的回收器是否不可调度。
         * @return 回收器不存在或无法调度时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !Reclaimer_ || !Reclaimer_->CanDispatch();
        }

        /**
         * @brief 请求关闭并排空协议根和已登记载体。
         * @return 等待一次排空；成功表示已退休，失败返回错误，物理状态由 IsRetired 查询。
         * @note 等待期间禁用取消；协程共享持有票据至结束。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<ProviderRetirementResult> override
        {
            const auto Self = this->shared_from_this();
            if (Retired_.load(std::memory_order_acquire))
            {
                const auto Failure = DrainFailure_.Load();
                if (Failure.Failed())
                    co_return std::unexpected(Failure);
                co_return ProviderRetirementResult{};
            }
            std::optional<Detail::ProviderSessionDrainCoordinator::DrainTurn> DrainOwner;
            while (!DrainOwner)
            {
                auto Acquired = co_await DrainCoordinator_.Acquire();
                if (!Acquired)
                    co_return std::unexpected(Acquired.error());
                if (Acquired->IsOwner())
                    DrainOwner.emplace(std::move(*Acquired));
                else
                {
                    const auto Joined = Acquired->Outcome();
                    co_return Detail::ProviderRetirementResultOf(Joined);
                }
            }

            auto DrainOutcome =
                Detail::ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            try
            {
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                RequestClose();
                const auto Root = Root_.load(std::memory_order_acquire);
                const auto Result = co_await Resources_.Drain(Root, Executor_);
                RecordDrainAttemptFailure(Result.Error);
                const bool PhysicallyReady = Result.Complete && PhysicalRetirementReady();
                if (PhysicallyReady)
                    ReleaseResources();
                else if (!Detail::IsRetryableProviderDrainFailure(Result.Error))
                    RecordDrainFailure({Prism::Fault::Code::Blocked});
                if (Retired_.load(std::memory_order_acquire))
                    Storage_->Collect();
                else
                {
                    Storage_->Retain(Self);
                    if (!IsRetryScheduled())
                    {
                        RequestRetirement();
                    }
                }
                const auto DurableFailure = DrainFailure_.Load();
                if (DurableFailure.Failed())
                {
                    DrainOutcome = Detail::ProviderDrainOutcome::Failed(DurableFailure);
                }
                else
                {
                    DrainOutcome = Detail::ClassifyProviderDrainAttempt(Result.Error, PhysicallyReady,
                        IsDispatchUnavailable());
                }
                if (DrainOutcome.State == Detail::ProviderDrainState::Failed)
                {
                    (void)DrainFailure_.TrySet(DrainOutcome.Cause);
                }
            }
            catch (...)
            {
                const auto Failure =
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
                RecordDrainFailure(Failure);
                const auto DurableFailure = DrainFailure_.Load();
                if (DurableFailure.Failed())
                {
                    DrainOutcome = Detail::ProviderDrainOutcome::Failed(DurableFailure);
                }
                else
                {
                    DrainOutcome = Detail::ProviderDrainOutcome::Failed(Failure);
                }
            }
            DrainOwner->SetResult(DrainOutcome);
            co_return Detail::ProviderRetirementResultOf(DrainOutcome);
        }

        /**
         * @brief 核验接入已结束且根资源与载体均满足退休条件。
         * @return 条件全部满足时返回 true，否则返回 false。
         * @note 返回 true 只表示可以释放，资源释放由调用方执行。
         */
        [[nodiscard]] auto PhysicalRetirementReady() const noexcept
            -> bool
        {
            if (!AcceptFinished_.load(std::memory_order_acquire))
            {
                return false;
            }
            return Resources_.IsRetired(Root_.load(std::memory_order_acquire));
        }

    private:
        /** @brief 已请求关闭时关闭刚接入的多路复用根。 */
        auto OnMuxRootSessionAttached() noexcept
            -> void override
        {
            if (CloseRequested_.load(std::memory_order_acquire))
            {
                Resources_.CloseRootOnly(Root_.load(std::memory_order_acquire));
            }
        }

        /** @brief 请求关闭并保留票据，在条件满足时安排退休。 */
        auto RetainMuxRootTicket() noexcept
            -> void override
        {
            RequestClose();
            Storage_->Retain(this->shared_from_this());
            if (DrainCoordinator_.SignalMuxRootRetirement())
                RequestRetirement();
        }

        /** @brief 持有退休票据并启动一次退休重试。 */
        struct RetryCommand final
        {
            /** @brief 使退休票据在重试动作期间存活的共享句柄。 */
            Pointer Owner;

            /** @brief 在所属执行域启动一次退休重试。 */
            auto operator()() noexcept
                -> void
            {
                Owner->StartRetry();
            }
        };

        /** @brief 处理退休重试的结果和票据保留状态。 */
        struct RetryCompletion final
        {
            /** @brief 使退休票据在重试动作期间存活的共享句柄。 */
            Pointer Owner;

            /**
             * @brief 记录重试结果并维护票据保留状态。
             * @param Exception 重试协程的异常；为空时检查结果。
             * @param Result 退休重试的类型化结果。
             */
            auto operator()(std::exception_ptr Exception, ProviderRetirementResult Result) noexcept
                -> void
            {
                if (Exception)
                {
                    Owner->RecordDrainFailure(
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception)));
                }
                else if (!Result)
                {
                    Owner->RecordDrainAttemptFailure(Result.error());
                }
                if (Owner->Retired_.load(std::memory_order_acquire))
                {
                    Owner->Storage_->Collect();
                }
                else
                {
                    Owner->Storage_->Retain(Owner);
                }
                Owner->FinishScheduledRetry();
            }
        };

        /** @brief 退休重试已预约投递的状态位。 */
        static constexpr std::uint8_t RetryScheduledFlag{0x01U};
        /** @brief 在已有重试期间再次请求重试的状态位。 */
        static constexpr std::uint8_t RetryRequestedFlag{0x02U};

        /**
         * @brief 查询是否已预约退休重试投递。
         * @return 预约位已设置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetryScheduled() const noexcept
            -> bool
        {
            return (RetrySchedule_.load(std::memory_order_acquire) & RetryScheduledFlag) != 0U;
        }

        /** @brief 只由成功认领 schedule 位的调用者投递；失败保留 owner 与 typed cause。 */
        auto PostRetryCommand() noexcept
            -> void
        {
            const auto Self = this->shared_from_this();
            const auto Posted = Reclaimer_->Post(RetryCommand{Self});
            if (!Posted)
            {
                ClearRetrySchedule();
                Storage_->Retain(Self);
                RecordDrainFailure(Posted.error());
            }
        }

        /** @brief 清除重试投递预约位，保留其他状态位。 */
        auto ClearRetrySchedule() noexcept
            -> void
        {
            auto State = RetrySchedule_.load(std::memory_order_acquire);
            while ((State & RetryScheduledFlag) != 0U)
            {
                const auto Desired = static_cast<std::uint8_t>(State & ~RetryScheduledFlag);
                if (RetrySchedule_.compare_exchange_weak(State, Desired, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    return;
                }
            }
        }

        /** @brief 用同一原子状态交接完成中的 retry 请求，避免清零和采样之间丢唤醒。 */
        auto FinishScheduledRetry() noexcept
            -> void;

        /** @brief 只执行一次资源和代次租约释放，并发布退休状态。 */
        auto ReleaseResources() noexcept
            -> void;

        /** @brief 在执行器启动退休排空重试，失败时保留票据。 */
        auto StartRetry() noexcept
            -> void;

        /** @brief 持有并退休已登记的会话载体。 */
        SessionResult Resources_;
        /** @brief 会话持有的协议材料；退休后释放。 */
        std::atomic<std::shared_ptr<const Material>> Material_;
        /** @brief 接入会话持有的代次使用租约。 */
        Prism::Foundation::GenerationUseLease UseLease_;
        /** @brief 入站载体的原执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 载体执行域关联的上下文所有者。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 保留未退休票据的关闭资源存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 用于投递退休重试的执行域回收器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 接入或协议运行的首个失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 关闭和排空记录的持久失败。 */
        Prism::Fault::FailState DrainFailure_;
        /** @brief AcceptAttempt 的握手与发布代码是否已退栈。 */
        std::atomic<bool> AcceptFinished_{false};
        /** @brief 是否已请求关闭协议资源。 */
        std::atomic<bool> CloseRequested_{false};
        /** @brief 协调排空参与者和关闭请求的状态。 */
        Detail::ProviderSessionDrainCoordinator DrainCoordinator_;
        /** @brief 合并重试投递与再次请求的原子位。 */
        std::atomic<std::uint8_t> RetrySchedule_{0U};
        /** @brief 是否已有调用者认领资源释放。 */
        std::atomic<bool> Releasing_{false};
        /** @brief 是否已释放资源并发布退休状态。 */
        std::atomic<bool> Retired_{false};
    };
} // namespace Prism::Protocols

#include <Prism/Protocols/Common/Provider/Lifecycle/RetirementRun.hpp>
