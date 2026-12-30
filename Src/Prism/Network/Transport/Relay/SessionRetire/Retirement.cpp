/**
 * @file Retirement.cpp
 * @brief 中继会话退休所有者与重试交付实现。
 */
#include <Prism/Network/Transport/Relay/Session.hpp>

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Network/Transport/Relay/SessionRetire/Attempt.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>

#include <exception>
#include <memory>
#include <mutex>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /**
         * @brief 将退休过程捕获的异常转换为领域失败。
         * @param Error 待转换的异常；空异常指针映射为 Blocked。
         * @return 内存、原生系统或其他异常对应的失败。
         */
        [[nodiscard]] auto RetirementFailure(const std::exception_ptr& Error) noexcept
            -> Fault::Failure
        {
            return Fault::FromException(Error, Fault::Code::IoError, Fault::Code::Blocked);
        }
    } // namespace

    /** @brief 持有退休尝试及其所属会话退休对象。 */
    struct RelaySessionRetirement::AttemptLease final
    {
        /** @brief 退休尝试所属的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 本次退休尝试的回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
        /** @brief 尝试是否已正常完成。 */
        bool Completed{false};

        /** @brief 尝试未完成时记录不可交付，并保留已启动状态。 */
        ~AttemptLease()
        {
            if (!Completed)
                Owner->FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
        }
    };

    /** @brief 在执行域交付退休重试并处理未交付情形。 */
    struct RelaySessionRetirement::RetryDelivery final
    {
        /**
         * @brief 保存待交付的退休重试。
         * @param Value 共享持有的会话退休对象。
         * @param Attempt 共享持有的本次尝试回执。
         */
        RetryDelivery(std::shared_ptr<RelaySessionRetirement> Value,
            std::shared_ptr<RelaySessionRetirementAttempt> Attempt) noexcept
            : Owner(std::move(Value)), Receipt(std::move(Attempt))
        {
        }

        /**
         * @brief 禁止复制重试交付动作。
         * @param 1 不可复制的源动作。
         */
        RetryDelivery(const RetryDelivery&) = delete;

        /**
         * @brief 移交重试对象和回执。
         * @param Other 被移动的源动作。
         */
        RetryDelivery(RetryDelivery&& Other) noexcept
            : Owner(std::move(Other.Owner)), Receipt(std::move(Other.Receipt))
        {
        }

        /** @brief 交付动作未执行时尝试记录不可交付。 */
        ~RetryDelivery()
        {
            OnQuarantine();
        }

        /** @brief 将本次重试交给会话退休对象启动。 */
        auto operator()() noexcept
            -> void
        {
            auto Value = std::move(Owner);
            if (Value)
                Value->StartClaimed(std::move(Receipt));
        }

        /** @brief 未交付时争取执行权并将尝试标记为 Blocked。 */
        auto OnQuarantine() noexcept
            -> void
        {
            auto Value = std::move(Owner);
            if (Value && Receipt->TryClaimExecution())
                Value->FailedDelivery(Receipt, {Fault::Code::Blocked}, false);
        }

        /** @brief 待交付重试所属的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 待交付的退休尝试回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
    };

    /** @brief 接收退休重试的异步完成结果。 */
    struct RelaySessionRetirement::RetryCompletion final
    {
        /**
         * @brief 保存退休重试的完成回调状态。
         * @param Value 共享持有的会话退休对象。
         * @param Attempt 共享持有的本次尝试回执。
         */
        RetryCompletion(std::shared_ptr<RelaySessionRetirement> Value,
            std::shared_ptr<RelaySessionRetirementAttempt> Attempt) noexcept
            : Owner(std::move(Value)), Receipt(std::move(Attempt))
        {
        }

        /**
         * @brief 禁止复制退休重试的完成处理器。
         * @param 1 不可复制的源处理器。
         */
        RetryCompletion(const RetryCompletion&) = delete;

        /**
         * @brief 移交完成处理器的对象、回执和调用状态。
         * @param Other 被移动的源处理器。
         */
        RetryCompletion(RetryCompletion&& Other) noexcept
            : Owner(std::move(Other.Owner)), Receipt(std::move(Other.Receipt)), Invoked(Other.Invoked)
        {
        }

        /** @brief 回调被丢弃且提交已受理时记录不可交付。 */
        ~RetryCompletion()
        {
            if (Owner && !Invoked)
            {
                Receipt->MarkDropped();
                if (Receipt->SubmissionAccepted())
                    Owner->FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
            }
        }

        /**
         * @brief 交付退休重试的异常或结果。
         * @param Error 协程交付的异常；无异常时为空。
         * @param Result 协程返回的退休结果。
         */
        auto operator()(std::exception_ptr Error, RelaySessionRetirementResult Result) noexcept
            -> void
        {
            Invoked = true;
            if (Error)
                Owner->FailedDelivery(Receipt, RetirementFailure(Error), true);
            else
                Owner->CompleteAttempt(Receipt, Result);
        }

        /** @brief 接收本次完成结果的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 本次退休尝试的回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
        /** @brief 完成处理器是否已经执行。 */
        bool Invoked{false};
    };

    /** @brief 将会话退休对象与关闭存储关联。 */
    struct RelaySessionRetirement::StorageAnchor final : Prism::Executor::ClosingResource
    {
        /**
         * @brief 关联会话退休对象和其关闭存储。
         * @param Value 按值持有的关闭存储。
         * @param Owner 会话退休对象的弱引用。
         */
        StorageAnchor(std::shared_ptr<Prism::Executor::CloseStore> Value,
            std::weak_ptr<RelaySessionRetirement> Owner) noexcept
            : Storage(std::move(Value)), Retirement(std::move(Owner))
        {
        }

        /** @brief 请求关闭存储重试；发生异常时记录到会话退休对象。 */
        auto RequestRetirement()
            -> void override
        {
            try
            {
                Storage->Retry();
            }
            catch (...)
            {
                if (const auto Owner = Retirement.lock())
                    Owner->Record(RetirementFailure(std::current_exception()));
            }
        }

        /**
         * @brief 查询关联的会话退休对象是否已退休。
         * @return 对象不存在或已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            const auto Owner = Retirement.lock();
            return !Owner || Owner->IsRetired();
        }

        /**
         * @brief 查询关联对象是否无法派发退休工作。
         * @return 对象存在且派发不可用时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            const auto Owner = Retirement.lock();
            return Owner && Owner->IsDispatchUnavailable();
        }

        /**
         * @brief 关闭存储锚点不依赖其他资源先行退休。
         * @return 恒为 false。
         */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return false;
        }

        /** @brief 持有并驱动重试的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        /** @brief 避免形成所有权环的会话退休对象弱引用。 */
        std::weak_ptr<RelaySessionRetirement> Retirement;
    };

    RelaySessionRetirement::RelaySessionRetirement(std::shared_ptr<Prism::Executor::IoContextOwner> Context,
        std::weak_ptr<Prism::Executor::CloseStore> Storage,
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer) noexcept
        : Context_(std::move(Context)), Storage_(std::move(Storage)), Reclaimer_(std::move(Reclaimer))
    {
    }

    auto RelaySessionRetirement::Create(std::unique_ptr<RelaySession>& Session)
        -> std::expected<std::shared_ptr<RelaySessionRetirement>, Prism::Fault::Failure>
    {
        if (!Session || !Session->Active_ || Session->Transferred_ || !Session->OnWorker())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        try
        {
            const auto Executor = Session->Socket_->Executor();
            auto Storage = Prism::Executor::IoContextOwner::Storage(Executor);
            auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
            auto Context = Prism::Executor::IoContextOwner::Find(Executor);
            auto Reclaimer = Prism::Executor::ExecutorReaper::Create(Executor);
            if (!Reclaimer->CanDispatch())
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            auto Owner = std::shared_ptr<RelaySessionRetirement>(
                new RelaySessionRetirement(std::move(Context), Storage, std::move(Reclaimer)));
            Owner->ProcessStorage_ = ProcessStorage;
            Owner->Session_ = std::move(Session);
            return Owner;
        }
        catch (...)
        {
            return std::unexpected(RetirementFailure(std::current_exception()));
        }
    }

    auto RelaySessionRetirement::ReleaseUncommitted() noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (Retired_.load(std::memory_order_acquire))
        {
            const auto Failure = Failure_.Load();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        if (!Session_ || !Session_->OnWorker() || Session_->Transferred_ || Session_->HasTls() ||
            Armed_.load(std::memory_order_acquire) || CurrentAttempt_.load(std::memory_order_acquire) ||
            Unknown_.load(std::memory_order_acquire))
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        const auto Finished = Session_->Finish();
        if (!Finished)
            Record(Finished.error());
        if (!Session_->HasPendingRetirement())
        {
            Session_.reset();
            Retired_.store(true, std::memory_order_release);
            Collect();
        }
        return Finished;
    }

    auto RelaySessionRetirement::Arm() noexcept
        -> bool
    {
        if (Retired_.load(std::memory_order_acquire))
            return true;
        if (!Session_ || !Session_->OnWorker())
            return false;
        Armed_.store(true, std::memory_order_release);
        return true;
    }

    auto RelaySessionRetirement::Retire()
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        auto Owner = shared_from_this();
        try
        {
            return RetireOwned(Owner);
        }
        catch (...)
        {
            Owner->Record(RetirementFailure(std::current_exception()));
            throw;
        }
    }

    auto RelaySessionRetirement::RetireOwned(std::shared_ptr<RelaySessionRetirement> Owner)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
        if (Owner->IsRetired())
            co_return RelaySessionRetirementResult{Owner->Failure(), true};
        if (!Owner->Arm())
            co_return RelaySessionRetirementResult{{Fault::Code::InvalidArgument}, false};
        // 快速路径：已移交且位于原 worker 时同步退休，跳过 Attempt/AwaitRetirement 协程与 CloseStore 争用。
        if (!Owner->Unknown_.load(std::memory_order_acquire) &&
            !Owner->CurrentAttempt_.load(std::memory_order_acquire) && Owner->Session_ &&
            Owner->Session_->Transferred_ && Owner->Session_->OnWorker())
        {
            const auto SyncResult = Owner->Session_->FinishTransferredSync();
            if (!SyncResult)
                Owner->Record(SyncResult.error());
            const bool Finished = !Owner->Session_->HasPendingRetirement();
            if (Finished)
            {
                Owner->Session_.reset();
                Owner->Retired_.store(true, std::memory_order_release);
                Owner->Collect();
                if (const auto Storage = Owner->Storage_.lock())
                {
                    try
                    {
                        Storage->RetryDependents();
                    }
                    catch (...)
                    {
                        Owner->Record(RetirementFailure(std::current_exception()));
                    }
                }
                co_return RelaySessionRetirementResult{Owner->Failure_.Load(), true};
            }
            if (Owner->Failure_.Load().Succeeded())
                Owner->Record({Fault::Code::Blocked});
            co_return RelaySessionRetirementResult{Owner->Failure_.Load(), false};
        }
        Owner->EnsureRetained();
        const auto Claim = Owner->ClaimAttempt();
        if (!Claim)
            co_return RelaySessionRetirementResult{Claim.error(), false};
        const auto Receipt = Claim->Receipt;
        if (!Receipt->IsCompleted() && Receipt->TryClaimExecution())
        {
            AttemptLease Lease{Owner, Receipt};
            try
            {
                const auto Result = co_await Attempt(Owner, Receipt);
                Lease.Completed = true;
                Owner->CompleteAttempt(Receipt, Result);
            }
            catch (...)
            {
                Lease.Completed = true;
                Owner->FailedDelivery(Receipt, RetirementFailure(std::current_exception()),
                    Receipt->HasStarted());
            }
        }
        try
        {
            co_return co_await AwaitRetirement(Receipt);
        }
        catch (...)
        {
            co_return RelaySessionRetirementResult{RetirementFailure(std::current_exception()), false};
        }
    }

    auto RelaySessionRetirement::AwaitRetirement(std::shared_ptr<RelaySessionRetirementAttempt> Receipt)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Receipt)
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        try
        {
            co_return co_await Receipt->Wait();
        }
        catch (...)
        {
            co_return RelaySessionRetirementResult{RetirementFailure(std::current_exception()), false};
        }
    }

    auto RelaySessionRetirement::Attempt(std::shared_ptr<RelaySessionRetirement> Owner,
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        Receipt->MarkStarted();
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Owner->Retired_.load(std::memory_order_acquire))
            co_return RelaySessionRetirementResult{Owner->Failure_.Load(), true};
        if (Owner->Unknown_.load(std::memory_order_acquire))
        {
            const auto Failure = Owner->Failure_.Load();
            if (Failure.Failed())
            {
                co_return RelaySessionRetirementResult{Failure, false};
            }
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        }
        if (!Owner->Session_ || !Owner->Session_->OnWorker())
        {
            Owner->Unknown_.store(true, std::memory_order_release);
            co_return RelaySessionRetirementResult{{Fault::Code::InvalidArgument}, false};
        }
        AttemptLease Lease{Owner, Receipt};
        try
        {
            Prism::IoTransport::ControlResult Result;
            if (Owner->Session_->Transferred_)
            {
                Result = co_await Owner->Session_->FinishTransferred();
            }
            else
            {
                Result = co_await Owner->Session_->AbortUncommitted();
            }
            if (!Result)
                Owner->Record(Result.error());
        }
        catch (...)
        {
            Owner->Unknown_.store(true, std::memory_order_release);
            Owner->Record(RetirementFailure(std::current_exception()));
        }
        const bool Finished = !Owner->Session_->HasPendingRetirement();
        if (Finished)
        {
            Owner->Session_.reset();
        }
        else if (Owner->Failure_.Load().Succeeded())
            Owner->Record({Fault::Code::Blocked});
        Lease.Completed = true;
        co_return RelaySessionRetirementResult{Owner->Failure_.Load(), Finished};
    }

    auto RelaySessionRetirement::RequestRetirement()
        -> void
    {
        (void)RequestRetirementReceipt();
    }

    auto RelaySessionRetirement::RequestRetirementReceipt() noexcept
        -> std::expected<std::shared_ptr<RelaySessionRetirementAttempt>, Prism::Fault::Failure>
    {
        EnsureRetained();
        const auto Claim = ClaimAttempt();
        if (!Claim)
            return std::unexpected(Claim.error());
        if (!Claim->Start)
            return Claim->Receipt;
        const auto Receipt = Claim->Receipt;
        try
        {
            const auto Posted = Reclaimer_->Post(RetryDelivery(shared_from_this(), Receipt));
            if (!Posted && Receipt->TryClaimExecution())
                FailedDelivery(Receipt, Posted.error(), false);
            return Receipt;
        }
        catch (...)
        {
            const auto Failure = RetirementFailure(std::current_exception());
            if (Receipt->TryClaimExecution())
            {
                FailedDelivery(Receipt, Failure, false);
                return std::unexpected(Failure);
            }
            return Receipt;
        }
    }

    auto RelaySessionRetirement::ClaimAttempt() noexcept
        -> std::expected<AttemptClaim, Prism::Fault::Failure>
    {
        try
        {
            auto Current = CurrentAttempt_.load(std::memory_order_acquire);
            for (;;)
            {
                if (Current && !Current->IsCompleted())
                    return AttemptClaim{Current, false};
                if (Unknown_.load(std::memory_order_acquire))
                {
                    if (Failure_.Load().Failed())
                    {
                        return std::unexpected(Failure_.Load());
                    }
                    return std::unexpected(Fault::Failure{Fault::Code::Blocked});
                }
                if (!Retired_.load(std::memory_order_acquire) && !Armed_.load(std::memory_order_acquire))
                    return std::unexpected(Fault::Failure{Fault::Code::Blocked});
                auto Receipt = std::make_shared<RelaySessionRetirementAttempt>();
                if (!CurrentAttempt_.compare_exchange_weak(Current, Receipt, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                    continue;
                if (Retired_.load(std::memory_order_acquire))
                {
                    CompleteAttempt(Receipt, {Failure_.Load(), true});
                    return AttemptClaim{std::move(Receipt), false};
                }
                return AttemptClaim{std::move(Receipt), true};
            }
        }
        catch (...)
        {
            const auto Failure = RetirementFailure(std::current_exception());
            Record(Failure);
            return std::unexpected(Failure);
        }
    }

    auto RelaySessionRetirement::StartClaimed(std::shared_ptr<RelaySessionRetirementAttempt> Receipt) noexcept
        -> void
    {
        if (!Receipt->TryClaimExecution())
            return;
        try
        {
            auto Self = shared_from_this();
            auto Task = Attempt(Self, Receipt);
            Net::co_spawn(Reclaimer_->Executor(), std::move(Task), RetryCompletion(std::move(Self), Receipt));
            if (Receipt->AcceptSubmission())
                FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
        }
        catch (...)
        {
            FailedDelivery(Receipt, RetirementFailure(std::current_exception()), false);
        }
    }

    auto RelaySessionRetirement::FailedDelivery(const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
        const Prism::Fault::Failure Error, const bool Unknown) noexcept
        -> void
    {
        if (!Receipt || !Receipt->TryClaim())
            return;
        if (Unknown)
            Unknown_.store(true, std::memory_order_release);
        Record(Error);
        Receipt->CompleteClaimed({Failure_.Load(), false});
    }

    auto RelaySessionRetirement::CompleteAttempt(
        const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
        RelaySessionRetirementResult Result) noexcept
        -> void
    {
        if (!Receipt || !Receipt->TryClaim())
            return;
        if (Result.Failure.Failed())
            Record(Result.Failure);
        const auto First = Failure_.Load();
        if (First.Failed())
            Result.Failure = First;
        if (Result.Retired)
            Retired_.store(true, std::memory_order_release);
        Receipt->CompleteClaimed(Result);
        if (Result.Retired)
        {
            const auto Storage = Storage_.lock();
            Collect();
            try
            {
                if (Storage)
                    Storage->RetryDependents();
            }
            catch (...)
            {
                Record(RetirementFailure(std::current_exception()));
            }
        }
    }

    auto RelaySessionRetirement::EnsureRetained() noexcept
        -> void
    {
        if (const auto Storage = Storage_.lock())
        {
            Storage->Retain(shared_from_this());
            if (const auto ProcessStorage = ProcessStorage_.lock(); ProcessStorage && Storage != ProcessStorage)
            {
                std::shared_ptr<Prism::Executor::ClosingResource> Anchor;
                {
                    std::scoped_lock Lock(AnchorGate_);
                    Anchor = Anchor_.lock();
                }
                if (!Anchor)
                {
                    try
                    {
                        auto Created = std::make_shared<StorageAnchor>(Storage, weak_from_this());
                        {
                            std::scoped_lock Lock(AnchorGate_);
                            if (auto Existing = Anchor_.lock())
                            {
                                Anchor = std::move(Existing);
                            }
                            else
                            {
                                Anchor_ = Created;
                                Anchor = std::move(Created);
                            }
                        }
                        ProcessStorage->Retain(std::move(Anchor));
                    }
                    catch (...)
                    {
                    }
                }
                else
                {
                    ProcessStorage->Retain(std::move(Anchor));
                }
            }
        }
    }

    auto RelaySessionRetirement::Record(const Prism::Fault::Failure Error) noexcept
        -> void
    {
        Failure_.Record(Error);
        EnsureRetained();
    }

    auto RelaySessionRetirement::Collect() noexcept
        -> void
    {
        if (const auto Storage = Storage_.lock())
            Storage->Unretain(this);
        std::shared_ptr<Prism::Executor::ClosingResource> Anchor;
        {
            std::scoped_lock Lock(AnchorGate_);
            Anchor = Anchor_.lock();
        }
        if (Anchor)
        {
            if (const auto ProcessStorage = ProcessStorage_.lock())
                ProcessStorage->Unretain(Anchor.get());
        }
    }

    auto RelaySessionRetirement::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto RelaySessionRetirement::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return Unknown_.load(std::memory_order_acquire) || !Reclaimer_->CanDispatch();
    }
} // namespace Prism::Transport
