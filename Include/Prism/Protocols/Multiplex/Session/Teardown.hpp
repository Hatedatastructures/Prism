/**
 * @file Teardown.hpp
 * @brief 多路复用会话的启动、取消、关闭和资源拆除职责。
 * @details 关闭后等待任务和底层活动退休。
 */

#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Mux
{

    template <typename C, Prism::Memory::Restrict Memory>
    inline Session<C, Memory>::Session(SharedIoTransport Raw, const SessionOptions& Options)
        : Context_(Prism::Executor::IoContextOwner::Find(
              [&Options, &Raw]() -> Net::any_io_executor
              {
                  if (Options.Registry)
                  {
                      return Options.Registry->Executor();
                  }
                  return Raw->Executor();
              }())),
          Raw_(std::move(Raw)), Opt_(Options), Ex_(
                                                   [this]() -> Net::any_io_executor
                                                   {
                                                       if (Opt_.Registry)
                                                       {
                                                           return Opt_.Registry->Executor();
                                                       }
                                                       return Prism::Executor::MakeNewStrand(Raw_->Executor());
                                                   }()),
          Tasks_(
              [this]
              {
                  if (Opt_.Registry)
                  {
                      return Opt_.Registry;
                  }
                  return std::make_shared<Prism::Lifecycle::TaskRegistry>(Ex_);
              }()),
          Closing_(Prism::Executor::IoContextOwner::Storage(Ex_)), Identity_(Opt_.Identity),
          AcceptNotify_(Ex_, 1)
    {
        if (Raw_ && Opt_.timeout > std::chrono::milliseconds::zero())
        {
            Raw_->SetTimeout(Opt_.timeout);
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Create(SharedIoTransport Raw, const SessionOptions& Options)
        -> std::shared_ptr<Session<C, Memory>>
    {
        if (!Raw)
        {
            return {};
        }
        auto Self = std::shared_ptr<Session<C, Memory>>(new Session<C, Memory>(std::move(Raw), Options));
        Self->Start();
        return Self;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RequestClose() noexcept -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Self = this->weak_from_this().lock();
        if (!Self)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        if (IsRetired())
            return {};
        Closing_->Retain(Self);
        if (RetirementPending_.exchange(true, std::memory_order_acq_rel))
            return {};
        DispatchUnavailable_.store(false, std::memory_order_release);
        try
        {
            const auto Posted = Tasks_->Reclaimer()->Post(CloseCommand{Self});
            if (!Posted)
                return std::unexpected(Posted.error());
            return {};
        }
        catch (...)
        {
            const auto Failure = CloseException(std::current_exception());
            FailRetirement(Failure);
            return std::unexpected(Failure);
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline Session<C, Memory>::CloseCommand::~CloseCommand() noexcept
    {
        if (Owner && !Invoked)
            Owner->FailRetirement({Prism::Fault::Code::Blocked});
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseCommand::operator()() noexcept -> void
    {
        Invoked = true;
        Owner->StartRetirement();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseCommand::OnQuarantine() noexcept -> void
    {
        Invoked = true;
        Owner->FailRetirement({Prism::Fault::Code::Blocked});
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline Session<C, Memory>::CloseCompletion::~CloseCompletion() noexcept
    {
        if (!Owner || Invoked || Owner->IsRetired())
            return;
        auto Expected = CloseLaunchState::Submitting;
        if (Owner->CloseLaunch_.compare_exchange_strong(Expected, CloseLaunchState::Dropped,
                std::memory_order_acq_rel))
            return;
        if (Expected == CloseLaunchState::Idle)
            Owner->FailRetirement({Prism::Fault::Code::Blocked});
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseCompletion::operator()(std::exception_ptr Error,
        std::expected<void, Prism::Fault::Failure> Result) noexcept -> void
    {
        Invoked = true;
        if (Error)
            Owner->CloseFailure_.Record(CloseException(std::move(Error)));
        else if (!Result)
            Owner->CloseFailure_.Record(Result.error());
        Owner->RetirementPending_.store(false, std::memory_order_release);
        if (Owner->IsRetired())
            Owner->Closing_->Collect();
        else
            Owner->Closing_->Retain(Owner);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseException(std::exception_ptr Error) noexcept -> Prism::Fault::Failure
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
        catch (const boost::system::system_error& Failure)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Failure.code()));
        }
        catch (const std::system_error& Failure)
        {
            return Prism::Fault::FromNative(Failure.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::FailRetirement(Prism::Fault::Failure Failure) noexcept -> void
    {
        CloseFailure_.Record(Failure);
        DispatchUnavailable_.store(true, std::memory_order_release);
        if (const auto Self = this->weak_from_this().lock())
            Closing_->Retain(Self);
        RetirementPending_.store(false, std::memory_order_release);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::StartRetirement() noexcept -> void
    {
        if (IsRetired())
        {
            RetirementPending_.store(false, std::memory_order_release);
            Closing_->Collect();
            return;
        }
        (void)CloseOnExecutor();
        CloseLaunch_.store(CloseLaunchState::Submitting, std::memory_order_release);
        try
        {
            auto Self = this->shared_from_this();
            Net::co_spawn(Ex_, CloseSession(Self), CloseCompletion{Self});
        }
        catch (...)
        {
            CloseLaunch_.store(CloseLaunchState::Idle, std::memory_order_release);
            FailRetirement(CloseException(std::current_exception()));
            return;
        }
        if (CloseLaunch_.exchange(CloseLaunchState::Idle, std::memory_order_acq_rel) ==
            CloseLaunchState::Dropped)
            FailRetirement({Prism::Fault::Code::Blocked});
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Close() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Self = this->shared_from_this();
        Closing_->Retain(Self);
        try
        {
            return CloseSession(std::move(Self));
        }
        catch (...)
        {
            CloseFailure_.Record(CloseException(std::current_exception()));
            throw;
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseSession(std::shared_ptr<Session> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        try
        {
            co_await Net::dispatch(Self->Ex_, Net::use_awaitable);
            if (Self->IsRetired())
            {
                co_return Self->CloseReceipt();
            }
            if (!Self->CloseOnExecutor())
                co_return std::unexpected(Self->CloseFailure_.Load());
            const auto Drained = co_await Self->Tasks_->Drain();
            if (!Drained)
            {
                Self->CloseFailure_.Record(Drained.error());
                co_return std::unexpected(Self->CloseFailure_.Load());
            }
            co_await Net::dispatch(Self->Ex_, Net::use_awaitable);
            if (Self->IsRetired())
            {
                co_return Self->CloseReceipt();
            }
            Self->Plane_.reset();
            auto Raw = Self->Raw_;
            const auto Activity = [&Raw]() -> std::shared_ptr<Prism::Contract::TransportAction>
            {
                if (Raw)
                {
                    return Raw->Activity();
                }
                return nullptr;
            }();
            if (!Activity)
            {
                Self->CloseFailure_.Record({Prism::Fault::Code::Blocked});
                co_return std::unexpected(Self->CloseFailure_.Load());
            }
            const auto Carrier = co_await Activity->Drain();
            if (!Carrier)
                Self->CloseFailure_.Record(Carrier.error());
            co_await Net::dispatch(Self->Ex_, Net::use_awaitable);
            if (Self->IsRetired())
            {
                co_return Self->CloseReceipt();
            }
            if (!Activity->IsRetired())
            {
                Self->RawCloseAccepted_ = false;
                Self->CloseFailure_.Record({Prism::Fault::Code::Blocked});
                co_return std::unexpected(Self->CloseFailure_.Load());
            }
            Self->RetireStreamsOnExecutor();
            Self->Raw_.reset();
            Raw.reset();
            Self->Retired_.store(true, std::memory_order_release);
            Self->Closing_->Collect();
        }
        catch (...)
        {
            Self->CloseFailure_.Record(CloseException(std::current_exception()));
        }
        co_return Self->CloseReceipt();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseReceipt() const noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Failure = CloseFailure_.Load();
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        return {};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CloseOnExecutor() noexcept -> bool
    {
        if (!CloseStarted_)
        {
            CloseStarted_ = true;
            try
            {
                Teardown();
            }
            catch (...)
            {
                CloseFailure_.Record(CloseException(std::current_exception()));
                Tasks_->Block();
            }
            CancelRawOnExecutor();
            try
            {
                (void)Tasks_->Cancel();
            }
            catch (...)
            {
                CloseFailure_.Record(CloseException(std::current_exception()));
                Tasks_->Block();
            }
        }
        if (RawCloseAccepted_)
            return true;
        try
        {
            const auto Closed = Raw_->Close();
            if (!Closed)
                CloseFailure_.Record(Closed.error());
            else
                RawCloseAccepted_ = true;
        }
        catch (...)
        {
            CloseFailure_.Record(CloseException(std::current_exception()));
        }
        return RawCloseAccepted_;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RetireStreamsOnExecutor() noexcept -> void
    {
        if (StreamsRetired_)
        {
            return;
        }
        StreamsRetired_ = true;
        for (auto& [Id, Handle] : Streams_)
        {
            (void)Id;
            if (Handle)
            {
                Handle->DetachSession();
            }
        }
        Streams_.clear();
        Incoming_.clear();
        Flow_.clear();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Cancel() -> void
    {
        auto Self = this->shared_from_this();
        Net::dispatch(Ex_,
            [Self]
            {
                Self->Canceled_ = true;
                Self->CancelRawOnExecutor();
            });
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Start() -> void
    {
        auto Self = this->shared_from_this();
        Prism::Lifecycle::TaskRequest Request;
        Request.Context = Prism::Lifecycle::FromParent(Identity_);
        Request.StartOnSubmit = true;
        const auto WeakSelf = std::weak_ptr<Session>(Self);
        Request.Cancel = [WeakSelf]
        {
            if (const auto Owner = WeakSelf.lock())
                Owner->CancelRaw();
        };
        if (!Tasks_->SpawnTracked(std::move(Request), RunFrame(Self)))
        {
            Teardown();
            CancelRaw();
            (void)Raw_->Close();
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Teardown(const Prism::Fault::Failure ReadTerminal,
        const ProtocolEc& PendingError) -> void
    {
        if (SessionClosed_)
        {
            return;
        }
        SessionClosed_ = true;
        SessionRxBytes_ = 0;
        AcceptNotify_.close();
        WakeFlowWaiters();
        FailPendingWrites(PendingError);
        for (auto& [Id, Handle] : Streams_)
        {
            (void)Id;
            if (Handle)
            {
                if (ReadTerminal.Succeeded() || ReadTerminal.Code == Prism::Fault::Code::Eof)
                {
                    Handle->SetPeerEof();
                }
                else
                {
                    Handle->SetPeerFailure(ReadTerminal);
                }
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ReleasePendingWriteBudget(
        const std::shared_ptr<WriteRequest>& Request) noexcept -> void
    {
        if (!Request || Request->BudgetReleased || Opt_.MaxPendingWriteBytes == 0)
        {
            return;
        }
        PendingWriteBytes_ -= (std::min)(PendingWriteBytes_, Request->Frame.size());
        Request->BudgetReleased = true;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ProtocolErrorTeardown() -> void
    {
        Teardown(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        if (Raw_)
        {
            (void)Raw_->Close();
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RunFrame(std::shared_ptr<Session> Self) -> Net::awaitable<void>
    {
        auto Selected = co_await Prism::Transport::Takeover::Select(Self->Raw_);
        co_await Net::dispatch(Self->Ex_, Net::use_awaitable);
        if (!Selected || Self->SessionClosed_)
        {
            if (Selected)
            {
                Self->Teardown(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            else
            {
                Self->Teardown(Selected.error());
            }
            Self->CancelRaw();
            (void)Self->Raw_->Close();
            co_return;
        }
        Self->Plane_ = std::move(*Selected);
        Self->PlaneReady_ = true;
        Self->StartWriter();
        co_await Self->FrameLoop();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RunWriter(std::shared_ptr<Session> Self) -> Net::awaitable<void>
    {
        co_await Self->WriteLoop();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CancelRaw() noexcept -> void
    {
        try
        {
            auto Self = this->shared_from_this();
            Net::dispatch(Ex_, [Self] { Self->CancelRawOnExecutor(); });
        }
        catch (...)
        {
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CancelRawOnExecutor() noexcept -> void
    {
        try
        {
            if (Raw_)
            {
                const auto Canceled = Raw_->Cancel();
                if (!Canceled && CloseStarted_)
                    CloseFailure_.Record(Canceled.error());
            }
        }
        catch (...)
        {
            if (CloseStarted_)
                CloseFailure_.Record(CloseException(std::current_exception()));
        }
        WakeFlowWaiters();
        try
        {
            (void)AcceptNotify_.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            if (CloseStarted_)
                CloseFailure_.Record(CloseException(std::current_exception()));
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RequestRetirement() noexcept -> void
    {
        (void)RequestClose();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::IsRetired() const noexcept -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::IsDispatchUnavailable() const noexcept -> bool
    {
        return DispatchUnavailable_.load(std::memory_order_acquire);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::SupportsDependentRetry() const noexcept -> bool
    {
        return false;
    }

} // namespace Prism::Mux
