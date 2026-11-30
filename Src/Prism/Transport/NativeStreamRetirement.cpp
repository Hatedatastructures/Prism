/** @file NativeStreamRetirement.cpp @brief 原 worker 上的原生 TCP 最终关闭与失败重试。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Executor/ExecutorReclaimer.hpp>
#include <Prism/Transport/NativeStreamRetirement.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        [[nodiscard]] auto IsOnExecutor(const Net::any_io_executor& Executor) noexcept -> bool
        {
            if (const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>())
                return Strand->running_in_this_thread();
            if (const auto* Strand = Executor.target<Net::strand<Net::io_context::executor_type>>())
                return Strand->running_in_this_thread();
            if (const auto* Io = Executor.target<Net::io_context::executor_type>())
                return Io->running_in_this_thread();
            return false;
        }

        [[nodiscard]] auto ExceptionFailure(const std::exception_ptr& Error) noexcept -> Prism::Fault::Failure
        {
            try
            {
                if (Error)
                    std::rethrow_exception(Error);
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Value)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Value.code()));
            }
            catch (const std::system_error& Value)
            {
                return Prism::Fault::FromNative(Value.code());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
            return {Prism::Fault::Code::IoError};
        }
    } // namespace

    struct NativeStreamRetirement::RetryDelivery final
    {
        explicit RetryDelivery(std::weak_ptr<NativeStreamRetirement> Value) noexcept : Owner(std::move(Value))
        {
        }
        RetryDelivery(const RetryDelivery&) = delete;
        RetryDelivery(RetryDelivery&& Other) noexcept : Owner(std::move(Other.Owner))
        {
        }
        ~RetryDelivery()
        {
            OnQuarantine();
        }

        auto operator()() noexcept -> void
        {
            auto Value = std::exchange(Owner, {}).lock();
            if (Value)
                (void)Value->RunClaimed();
        }

        auto OnQuarantine() noexcept -> void
        {
            auto Value = std::exchange(Owner, {}).lock();
            if (Value)
                Value->FailedDelivery({Prism::Fault::Code::Blocked});
        }

        std::weak_ptr<NativeStreamRetirement> Owner;
    };

    struct NativeStreamRetirement::StorageAnchor final : Prism::Executor::ClosingResource
    {
        StorageAnchor(std::shared_ptr<Prism::Executor::ClosingStorage> Value,
            std::weak_ptr<NativeStreamRetirement> Owner) noexcept
            : Storage(std::move(Value)), Retirement(std::move(Owner))
        {
        }

        auto RequestRetirement() -> void override
        {
            try
            {
                Storage->Retry();
            }
            catch (...)
            {
                if (const auto Owner = Retirement.lock())
                    Owner->Record(ExceptionFailure(std::current_exception()));
            }
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            const auto Owner = Retirement.lock();
            return !Owner || Owner->IsRetired();
        }

        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override
        {
            const auto Owner = Retirement.lock();
            return Owner && Owner->IsDispatchUnavailable();
        }

        std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
        std::weak_ptr<NativeStreamRetirement> Retirement;
    };

    NativeStreamRetirement::NativeStreamRetirement(std::shared_ptr<Prism::Executor::ContextOwner> Context,
        std::weak_ptr<Prism::Executor::ClosingStorage> Storage,
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer) noexcept
        : Context_(std::move(Context)), Storage_(std::move(Storage)), Reclaimer_(std::move(Reclaimer))
    {
    }

    auto NativeStreamRetirement::Create(Net::any_io_executor Executor)
        -> std::expected<std::shared_ptr<NativeStreamRetirement>, Prism::Fault::Failure>
    {
        if (!Executor)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (!IsOnExecutor(Executor))
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        try
        {
            auto Storage = Prism::Executor::ContextOwner::Storage(Executor);
            auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
            auto Context = Prism::Executor::ContextOwner::Find(Executor);
            auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Executor);
            if (!Reclaimer->CanDispatch())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            auto Retirement = std::make_shared<TcpStreamRetirement>(Executor);
            auto Owner = std::shared_ptr<NativeStreamRetirement>(
                new NativeStreamRetirement(std::move(Context), Storage, std::move(Reclaimer)));
            std::shared_ptr<StorageAnchor> Anchor;
            if (Storage != ProcessStorage)
                Anchor = std::make_shared<StorageAnchor>(Storage, Owner);
            Owner->ProcessStorage_ = ProcessStorage;
            Owner->Anchor_ = Anchor;
            Owner->Retirement_ = std::move(Retirement);
            Storage->Retain(Owner);
            if (Anchor)
                ProcessStorage->Retain(Anchor);
            return Owner;
        }
        catch (...)
        {
            return std::unexpected(ExceptionFailure(std::current_exception()));
        }
    }

    auto NativeStreamRetirement::StreamRetirement() noexcept -> std::shared_ptr<TcpStreamRetirement>
    {
        if (!OnWorker())
            return {};
        if (Issued_)
            return {};
        if (Retired_.load(std::memory_order_acquire))
            return {};
        Issued_ = true;
        return Retirement_;
    }

    auto NativeStreamRetirement::AbandonUnbound() noexcept -> NativeStreamRetirementResult
    {
        if (Retired_.load(std::memory_order_acquire))
            return {Failure_.Load(), true};
        if (!OnWorker())
            return Reject({Prism::Fault::Code::InvalidArgument});
        if (Armed_.load(std::memory_order_acquire))
            return Reject({Prism::Fault::Code::Blocked});
        if (Retirement_.use_count() != 1)
            return Reject({Prism::Fault::Code::Blocked});
        Retirement_.reset();
        Retired_.store(true, std::memory_order_release);
        Collect();
        return {Failure_.Load(), true};
    }

    auto NativeStreamRetirement::Arm() noexcept -> bool
    {
        if (!OnWorker())
            return false;
        if (Retired_.load(std::memory_order_acquire))
            return true;
        if (!Issued_)
            return false;
        Armed_.store(true, std::memory_order_release);
        return true;
    }

    auto NativeStreamRetirement::Retire() -> Net::awaitable<NativeStreamRetirementResult>
    {
        try
        {
            return Attempt(weak_from_this());
        }
        catch (...)
        {
            Record(ExceptionFailure(std::current_exception()));
            throw;
        }
    }

    auto NativeStreamRetirement::Attempt(std::weak_ptr<NativeStreamRetirement> Owner)
        -> Net::awaitable<NativeStreamRetirementResult>
    {
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (const auto Value = Owner.lock())
                co_return Value->RetireOnWorker();
            co_return NativeStreamRetirementResult{{Prism::Fault::Code::Blocked}, false};
        }
        catch (...)
        {
            if (const auto Value = Owner.lock())
                Value->Record(ExceptionFailure(std::current_exception()));
            throw;
        }
    }

    auto NativeStreamRetirement::RetireOnWorker() noexcept -> NativeStreamRetirementResult
    {
        if (Retired_.load(std::memory_order_acquire))
            return {Failure_.Load(), true};
        if (!OnWorker())
            return Reject({Prism::Fault::Code::InvalidArgument});
        if (!Armed_.load(std::memory_order_acquire))
            return Reject({Prism::Fault::Code::Blocked});
        if (Running_.exchange(true, std::memory_order_acq_rel))
            return Reject({Prism::Fault::Code::Blocked});
        return RunClaimed();
    }

    auto NativeStreamRetirement::RunClaimed() noexcept -> NativeStreamRetirementResult
    {
        if (!OnWorker())
        {
            FailedDelivery({Prism::Fault::Code::InvalidArgument});
            return {Failure_.Load(), false};
        }
        const auto Result = Retirement_->Close();
        if (!Result)
            Record(Result.error());
        const bool Finished = Result.has_value() && Retirement_->IsClosed();
        if (Finished)
        {
            Retirement_.reset();
            Retired_.store(true, std::memory_order_release);
        }
        Running_.store(false, std::memory_order_release);
        if (Finished)
            Collect();
        return {Failure_.Load(), Finished};
    }

    auto NativeStreamRetirement::RequestRetirement() -> void
    {
        if (Retired_.load(std::memory_order_acquire))
            return;
        if (!Armed_.load(std::memory_order_acquire))
            return;
        if (Running_.exchange(true, std::memory_order_acq_rel))
            return;
        if (Retired_.load(std::memory_order_acquire))
        {
            Running_.store(false, std::memory_order_release);
            return;
        }
        (void)Reclaimer_->Post(RetryDelivery(weak_from_this()));
    }

    auto NativeStreamRetirement::Reject(const Prism::Fault::Failure Error) noexcept
        -> NativeStreamRetirementResult
    {
        Record(Error);
        return {Failure_.Load(), false};
    }

    auto NativeStreamRetirement::FailedDelivery(const Prism::Fault::Failure Error) noexcept -> void
    {
        Record(Error);
        Running_.store(false, std::memory_order_release);
    }

    auto NativeStreamRetirement::Record(const Prism::Fault::Failure Error) noexcept -> void
    {
        Failure_.Record(Error);
        if (const auto Storage = Storage_.lock())
            Storage->Retain(shared_from_this());
        if (const auto Anchor = Anchor_.lock())
            if (const auto ProcessStorage = ProcessStorage_.lock())
                ProcessStorage->Retain(Anchor);
    }

    auto NativeStreamRetirement::Collect() noexcept -> void
    {
        if (const auto Storage = Storage_.lock())
            Storage->Collect();
        if (const auto ProcessStorage = ProcessStorage_.lock())
            ProcessStorage->Collect();
    }

    auto NativeStreamRetirement::OnWorker() const noexcept -> bool
    {
        return IsOnExecutor(Reclaimer_->Executor());
    }

    auto NativeStreamRetirement::IsRetired() const noexcept -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto NativeStreamRetirement::IsDispatchUnavailable() const noexcept -> bool
    {
        return !Reclaimer_->CanDispatch();
    }
} // namespace Prism::Transport
