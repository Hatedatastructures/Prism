/**
 * @file Retirement.hpp
 * @brief XHTTP 接入状态的退休与重试管理。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <exception>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Xhttp::Detail
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 记录物理退休进度和本次尝试的首个错误。 */
    struct FactoryRetirementReceipt final
    {
        /** @brief true 表示全部已查看资源物理退休，false 表示仍需重试。 */
        bool Completed{false};
        /** @brief 尝试期间记录的首个错误。 */
        Prism::Fault::Failure Failure;
    };

    namespace Detail
    {
        /**
         * @brief 判断失败是否仅由本地关闭意图造成。
         * @param Closing 调用方是否已设置本地关闭意图。
         * @param Failure 待检查的首个 failure。
         * @return 关闭意图有效且失败为取消时返回 true，否则返回 false。
         */
        [[nodiscard]] inline auto IsLocalCloseCancellation(const bool Closing,
            const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Closing && Failure.Code == Prism::Fault::Code::Canceled &&
                (!Failure.Native || Failure.Native == std::make_error_code(std::errc::operation_canceled) ||
                    Failure.Native ==
                        static_cast<std::error_code>(
                            Net::error::make_error_code(Net::error::operation_aborted)));
        }

        /**
         * @brief 只保留退休尝试中的首个失败。
         * @param Primary 借用并更新的首个失败槽位。
         * @param Next 借用的候选 failure。
         */
        inline auto RecordRetirementFailure(Prism::Fault::Failure& Primary,
            const Prism::Fault::Failure& Next) noexcept
            -> void
        {
            if (!Primary.Failed() && Next.Failed())
            {
                Primary = Next;
            }
        }

        /**
         * @brief 等待工厂 driver 完成或复用已完成状态。
         * @tparam Channel 提供 async_receive 的通道类型。
         * @param DriverDone 工厂 driver 完成通道；可为空。
         * @param Started driver 是否已经启动。
         * @param Completed 借用并更新的 driver 完成标志。
         * @return 未启动或已完成时返回成功；等待或通道失败返回首个 failure。
         */
        template <class Channel>
        [[nodiscard]] auto DrainFactoryDriver(const std::shared_ptr<Channel>& DriverDone, bool Started,
            bool& Completed)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (!Started || Completed)
            {
                co_return Prism::Fault::Failure{};
            }
            if (!DriverDone)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            }
            boost::system::error_code Error;
            const auto Failure =
                co_await DriverDone->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            }
            Completed = true;
            co_return Failure;
        }

        /**
         * @brief 排空 transport activity 及可用的 writer。
         * @tparam Transport 提供 Activity 和可选 writer 排空能力的类型。
         * @param Value 待排空的 transport；为空时视为已排空。
         * @param FirstFailure 借用并更新的首个 retirement failure。
         * @return transport 及可选 writer 均退休时返回 true，否则返回 false。
         */
        template <class Transport>
        [[nodiscard]] auto DrainTransportActivity(const std::shared_ptr<Transport>& Value,
            Prism::Fault::Failure& FirstFailure)
            -> Net::awaitable<bool>
        {
            if (!Value)
                co_return true;
            const auto Activity = Value->Activity();
            if (!Activity)
            {
                RecordRetirementFailure(FirstFailure, {Prism::Fault::Code::Blocked});
                co_return false;
            }
            const auto Drained = co_await Activity->Drain();
            if (!Drained)
                RecordRetirementFailure(FirstFailure, Drained.error());
            bool Complete = Activity->IsRetired();
            if constexpr (requires {
                              Value->DrainWriter();
                              Value->WriterIsRetired();
                          })
            {
                const auto Writer = co_await Value->DrainWriter();
                if (!Writer)
                    RecordRetirementFailure(FirstFailure, Writer.error());
                Complete = Value->WriterIsRetired() && Complete;
            }
            if (!Complete)
                RecordRetirementFailure(FirstFailure, {Prism::Fault::Code::Blocked});
            co_return Complete;
        }

        /**
         * @brief 关闭并排空 XHTTP 会话状态的全部资源。
         * @tparam State 提供 transport、wire、encrypted 和 driver 状态的类型。
         * @param Value 借用至协程结束并更新完成标志的会话状态。
         * @return 含本轮物理退休判断和首个 failure 的回执。
         * @details driver 退栈后才允许销毁数据面资源。
         */
        template <class State>
        [[nodiscard]] auto CloseAndDrainState(State& Value)
            -> Net::awaitable<FactoryRetirementReceipt>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            bool Complete = true;
            Prism::Fault::Failure FirstFailure;
            if constexpr (requires { Value.Closing.store(true); })
            {
                Value.Closing.store(true, std::memory_order_release);
            }
            else if constexpr (requires { Value.Closing = true; })
            {
                Value.Closing = true;
            }
            if (Value.Transport)
            {
                const auto Closed = Value.Transport->Close();
                if (!Closed)
                    RecordRetirementFailure(FirstFailure, Closed.error());
                if constexpr (requires { Value.Transport->CloseFailure(); })
                    RecordRetirementFailure(FirstFailure, Value.Transport->CloseFailure());
            }
            if constexpr (requires { Value.CloseFailure; })
                RecordRetirementFailure(FirstFailure, Value.CloseFailure);
            // 工厂失败回滚不等待优雅半关闭：先解除底层 I/O 的等待，再等待各层真实退栈。
            if (Value.Encrypted)
            {
                const auto Canceled = Value.Encrypted->Cancel();
                if (!Canceled)
                    RecordRetirementFailure(FirstFailure, Canceled.error());
            }
            if constexpr (requires { Value.Session->CloseWrites(); })
            {
                if (Value.Session)
                    Value.Session->CloseWrites();
            }
            if (Value.Wire)
                Value.Wire->Close();
            if (Value.Encrypted)
            {
                const auto Closed = Value.Encrypted->Close();
                if (!Closed)
                    RecordRetirementFailure(FirstFailure, Closed.error());
            }
            Complete = co_await DrainTransportActivity(Value.Transport, FirstFailure) && Complete;
            if (Value.Wire)
            {
                const auto Drained = co_await Value.Wire->Drain();
                if (!Drained)
                    RecordRetirementFailure(FirstFailure, Drained.error());
                Complete = Value.Wire->IsRetired() && Complete;
            }
            if (Value.Encrypted)
            {
                const auto Activity = Value.Encrypted->Activity();
                if (!Activity)
                {
                    RecordRetirementFailure(FirstFailure, {Prism::Fault::Code::Blocked});
                    Complete = false;
                }
                else
                {
                    const auto Drained = co_await Activity->Drain();
                    if (!Drained)
                        RecordRetirementFailure(FirstFailure, Drained.error());
                    Complete = Activity->IsRetired() && !Value.Encrypted->IsOpen() && Complete;
                }
            }
            const auto Driver =
                co_await DrainFactoryDriver(Value.DriverDone, Value.DriverStarted, Value.DriverCompleted);
            // 数据面借用对象必须在 driver coroutine 真实退栈后才销毁：取消的叶 socket 等待
            // 只在 executor 上稍后恢复驱动协程，提前 reset 会形成 use-after-free。

            if (Driver.Failed())
                RecordRetirementFailure(FirstFailure, Driver);
            if (Value.DriverStarted && !Value.DriverCompleted)
                Complete = false;
            // 本函数只会在本地关闭意图（Closing）下取消在途 I/O；若全部层已物理退休，
            // 该取消只是关闭唤醒的结果，不得覆盖此前真实 Native 失败。
            if (Complete && IsLocalCloseCancellation(true, FirstFailure))
                FirstFailure = Prism::Fault::Failure{};
            if (!Complete && FirstFailure.Succeeded())
                FirstFailure = {Prism::Fault::Code::Blocked};
            co_return FactoryRetirementReceipt{Complete, FirstFailure};
        }

    } // namespace Detail

    /**
     * @brief 在会话执行域关闭并排空 XHTTP 状态，未完成时保留资源供重试。
     * @tparam State 提供 CloseAndDrain 的会话状态类型。
     */
    template <class State>
    class RetireCtrl final : public Prism::Executor::ClosingResource,
                             public std::enable_shared_from_this<RetireCtrl<State>>
    {
        /** @brief 持有退休控制器，并在执行域启动重试。 */
        struct RetryCommand final
        {
            /** @brief 投递和执行期间保活的退休控制器。 */
            std::shared_ptr<RetireCtrl> Owner;

            /** @brief 在退休执行域启动一次重试。 */
            auto operator()() noexcept
                -> void
            {
                Owner->StartRetry();
            }
        };

        /** @brief 接收退休重试结果，失败时保留尚未退休的资源。 */
        struct RetryCompletion final
        {
            /** @brief 完成回调期间保活的退休控制器。 */
            std::shared_ptr<RetireCtrl> Owner;

            /**
             * @brief 结束本次重试调度并按结果保留 owner。
             * @param Exception 重试协程异常；成功时为 nullptr。
             * @param Result 重试协程结果；失败表示资源尚未退休。
             */
            auto operator()(std::exception_ptr Exception,
                std::expected<void, Prism::Fault::Failure> Result) noexcept
                -> void
            {
                Owner->Scheduled_.store(false, std::memory_order_release);
                if (Exception)
                {
                    Owner->RecordFailure(
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception)));
                    Owner->Storage_->Retain(Owner);
                }
                else if (!Result)
                {
                    Owner->Storage_->Retain(Owner);
                }
            }
        };

    public:
        /**
         * @brief 创建退休对象及其执行域。
         * @param Executor 会话使用的执行器。
         * @return 新建的退休对象共享句柄。
         */
        [[nodiscard]] static auto Prepare(const Net::any_io_executor& Executor)
            -> std::shared_ptr<RetireCtrl>
        {
            auto Context = Prism::Executor::IoContextOwner::Find(Executor);
            auto Storage = Prism::Executor::IoContextOwner::Storage(Executor);
            auto Reclaimer = Prism::Executor::ExecutorReaper::Create(Prism::Executor::MakeNewStrand(Executor));
            return std::shared_ptr<RetireCtrl>(
                new RetireCtrl(std::move(Context), std::move(Storage), std::move(Reclaimer)));
        }

        /**
         * @brief 挂接待退休状态。
         * @param Value 要共享持有的状态；已有状态时忽略。
         */
        auto Attach(std::shared_ptr<State> Value) noexcept
            -> void
        {
            if (!State_)
            {
                State_ = std::move(Value);
            }
        }

        /**
         * @brief 记录原因并尝试退休状态。
         * @param Cause 待保留的已有错误，可为成功值。
         * @return 本轮物理退休且无首因时返回成功；其它情况返回首因或 Blocked。
         * @note 错误与物理退休状态独立，通过 IsRetired 查询后者。
         * @details 已有尝试在途时立即返回。
         */
        [[nodiscard]] auto Retire(Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            RecordFailure(Cause);
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            bool Idle = false;
            if (!Running_.compare_exchange_strong(Idle, true, std::memory_order_acq_rel))
            {
                Storage_->Retain(this->shared_from_this());
                const auto Failure = Failure_.Load();
                if (Failure.Failed())
                    co_return Failure;
                co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            }

            const auto Receipt = co_await RetireState(this->shared_from_this());
            RecordFailure(Receipt.Failure);
            Running_.store(false, std::memory_order_release);
            if (Receipt.Completed)
            {
                CompleteRetirement();
            }
            else
            {
                Storage_->Retain(this->shared_from_this());
                RequestRetirement();
            }
            const auto Failure = Failure_.Load();
            if (Failure.Failed())
                co_return Failure;
            if (!Receipt.Completed)
                co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            co_return Prism::Fault::Failure{};
        }

        /** @brief 请求在退休执行域重试且不等待完成。 */
        auto RequestRetirement()
            -> void override
        {
            if (Retired_.load(std::memory_order_acquire) ||
                Scheduled_.exchange(true, std::memory_order_acq_rel))
            {
                return;
            }
            const auto Self = this->shared_from_this();
            const auto Posted = Reclaimer_->Post(RetryCommand{Self});
            if (!Posted)
            {
                Scheduled_.store(false, std::memory_order_release);
                RecordFailure(Posted.error());
                Storage_->Retain(Self);
            }
        }

        /**
         * @brief 查询状态是否已物理退休。
         * @return 已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询退休执行域是否无法投递。
         * @return 无法投递时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !Reclaimer_ || !Reclaimer_->CanDispatch();
        }

    private:
        /**
         * @brief 只记录首个非成功 retirement failure。
         * @param Failure 候选 failure。
         */
        auto RecordFailure(const Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (Failure.Failed())
            {
                // TrySet 的返回值只报告首因发布胜负；Receipt 仍独立报告物理完成。
                (void)Failure_.TrySet(Failure);
            }
        }

        /**
         * @brief 捕获退休执行域、保留存储和重试执行器。
         * @param Context 退休期间保活到完成回调的控制上下文。
         * @param Storage 保留未完成退休对象和会话状态的关闭存储。
         * @param Reclaimer 投递并执行重试任务的执行器。
         */
        RetireCtrl(std::shared_ptr<Prism::Executor::IoContextOwner> Context,
            std::shared_ptr<Prism::Executor::CloseStore> Storage,
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer)
            : Context_(std::move(Context)), Storage_(std::move(Storage)), Reclaimer_(std::move(Reclaimer))
        {
        }

        /**
         * @brief 在退休执行域关闭并排空已挂接状态。
         * @param Owner 按值保活并在本次尝试期间使用的退休控制器。
         * @return 含物理退休判断和首个 failure 的尝试回执。
         */
        [[nodiscard]] static auto RetireState(std::shared_ptr<RetireCtrl> Owner)
            -> Net::awaitable<FactoryRetirementReceipt>
        {
            try
            {
                co_await Net::dispatch(Owner->Reclaimer_->Executor(), Net::use_awaitable);
                co_await Net::this_coro::throw_if_cancelled(false);
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                const auto RetiringState = Owner->State_;
                if (!RetiringState)
                    co_return FactoryRetirementReceipt{true, {}};
                const auto Receipt = co_await RetiringState->CloseAndDrain();
                Owner->RecordFailure(Receipt.Failure);
                co_return Receipt;
            }
            catch (...)
            {
                const auto Failure =
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
                Owner->RecordFailure(Failure);
                co_return FactoryRetirementReceipt{false, Failure};
            }
        }

        /**
         * @brief 在退休执行域运行一次独占重试。
         * @param Owner 按值保活并在本次尝试期间使用的退休控制器。
         * @return 物理退休完成时返回成功；失败或未完成返回首个 cause 或 Blocked。
         * @details 物理完成后历史 failure 仍保留。
         */
        [[nodiscard]] static auto RetryOnExecutor(std::shared_ptr<RetireCtrl> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            bool Idle = false;
            if (!Owner->Running_.compare_exchange_strong(Idle, true, std::memory_order_acq_rel))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto Receipt = co_await RetireState(Owner);
            Owner->RecordFailure(Receipt.Failure);
            Owner->Running_.store(false, std::memory_order_release);
            if (Receipt.Completed)
            {
                Owner->CompleteRetirement();
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            Owner->Storage_->Retain(Owner);
            const auto Failure = Owner->Failure_.Load();
            if (Failure.Failed())
            {
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        /** @brief 启动异步重试；失败时清除调度标志并保留 owner。 */
        auto StartRetry() noexcept
            -> void
        {
            if (Retired_.load(std::memory_order_acquire))
            {
                Scheduled_.store(false, std::memory_order_release);
                return;
            }
            const auto Self = this->shared_from_this();
            try
            {
                Net::co_spawn(Reclaimer_->Executor(), RetryOnExecutor(Self), RetryCompletion{Self});
            }
            catch (...)
            {
                Scheduled_.store(false, std::memory_order_release);
                RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                Storage_->Retain(Self);
            }
        }

        /** @brief 释放已退休状态与控制上下文并标记物理完成。 */
        auto CompleteRetirement() noexcept
            -> void
        {
            State_.reset();
            Context_.reset();
            Retired_.store(true, std::memory_order_release);
            Storage_->Collect();
        }

        /** @brief 物理退休完成前保活会话执行器上下文的 owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 保留未完成退休 owner 的进程关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 投递并执行退休重试任务的执行器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 已挂接并等待真实关闭和排空的会话状态。 */
        std::shared_ptr<State> State_;
        /** @brief true 表示一轮退休尝试正在执行，false 表示当前空闲。 */
        std::atomic<bool> Running_{false};
        /** @brief true 表示重试已调度，false 表示没有待执行调度。 */
        std::atomic<bool> Scheduled_{false};
        /** @brief true 表示已物理退休，false 表示仍需关闭或排空。 */
        std::atomic<bool> Retired_{false};
        /** @brief 所有尝试中保留的首个 retirement failure。 */
        Prism::Fault::FailState Failure_;
    };
} // namespace Prism::Xhttp::Detail
