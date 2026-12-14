/** @file Session.cpp @brief Hysteria2 根会话、关闭与真实排空。 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Pump/State.hpp>

namespace Prism::Hysteria2
{
    auto DatagramSession::Create(Options OptionsValue)
        -> std::shared_ptr<DatagramSession>
    {
        if (!OptionsValue.Executor)
            return {};
        if (!OptionsValue.Provider)
            return {};
        if (!OptionsValue.Lease)
            return {};
        if (!OptionsValue.Services.Associations)
            return {};
        if (OptionsValue.IdleTimeout <= std::chrono::milliseconds::zero())
            return {};
        if (OptionsValue.IdleTimeout > PumpState::MaximumIdleTimeout)
            return {};
        return std::shared_ptr<DatagramSession>(new DatagramSession(std::move(OptionsValue)));
    }

    DatagramSession::DatagramSession(Options OptionsValue)
        : Options_(std::move(OptionsValue)), Report_{Options_.AccountId}
    {
        Options_.Executor = Prism::Executor::MakeStrand(std::move(Options_.Executor));
        Report_.Metadata = Options_.Metadata;
        Budget_ = Prism::Account::TransferFor(Options_.Lease.Binding());
    }

    DatagramSession::~DatagramSession() noexcept
    {
        (void)Close();
    }

    auto DatagramSession::Start()
        -> void
    {
        auto Self = shared_from_this();
        try
        {
            Net::dispatch(Options_.Executor, [Self] { Self->StartOnExecutor(); });
        }
        catch (...)
        {
            const auto Error = std::current_exception();
            if (State_)
            {
                State_->RememberFailure(PumpState::ExceptionFailure(Error));
                (void)Close();
                Complete(Error);
            }
            throw;
        }
    }

    auto DatagramSession::StartOnExecutor()
        -> void
    {
        if (Started_)
            return;
        if (Closing_)
            return;
        auto Self = shared_from_this();
        State_ = std::make_shared<PumpState>(Self);
        Started_ = true;
        try
        {
            Net::co_spawn(Options_.Executor, Self->Run(),
                [Self](std::exception_ptr Error) { Self->Complete(std::move(Error)); });
        }
        catch (...)
        {
            const auto Error = std::current_exception();
            State_->RememberFailure(PumpState::ExceptionFailure(Error));
            (void)Close();
            Complete(Error);
            throw;
        }
    }

    auto DatagramSession::Close() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (ClosePosted_.exchange(true, std::memory_order_acq_rel))
            return {};
        auto Self = weak_from_this().lock();
        if (!Self)
            return CloseOnExecutor();
        try
        {
            Net::dispatch(Options_.Executor,
                [Self]
                {
                    if (!Self->CloseOnExecutor())
                        Self->ClosePosted_.store(false, std::memory_order_release);
                });
            return {};
        }
        catch (...)
        {
            ClosePosted_.store(false, std::memory_order_release);
            return std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
        }
    }

    auto DatagramSession::CloseOnExecutor() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Retired_)
            return {};
        Closing_ = true;
        if (!State_)
        {
            if (ProviderClosed_)
                return {};
            auto Result = std::expected<void, Prism::Fault::Failure>{};
            try
            {
                Options_.Provider->Cancel();
            }
            catch (...)
            {
                Result = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            try
            {
                Options_.Provider->Close();
            }
            catch (...)
            {
                if (Result)
                    Result = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            if (Result)
                ProviderClosed_ = true;
            return Result;
        }
        auto Result = State_->Stop();
        State_->FinishInput();
        if (!State_->CarrierControlsAccepted)
        {
            auto Canceled = std::expected<void, Prism::Fault::Failure>{};
            auto Closed = std::expected<void, Prism::Fault::Failure>{};
            try
            {
                Canceled = State_->Datagram->Cancel();
            }
            catch (...)
            {
                Canceled = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            try
            {
                Closed = State_->Datagram->Close();
            }
            catch (...)
            {
                Closed = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            if (!Canceled)
            {
                if (Result)
                    Result = std::unexpected(Canceled.error());
            }
            if (!Closed)
            {
                if (Result)
                    Result = std::unexpected(Closed.error());
            }
            if (Canceled)
            {
                if (Closed)
                    State_->CarrierControlsAccepted = true;
            }
        }
        if (!Result)
            State_->PublishFailure(Result.error());
        return Result;
    }

    auto DatagramSession::Run()
        -> Net::awaitable<void>
    {
        auto State = State_;
        std::exception_ptr Error;
        try
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_await (PumpState::GuardRootTask(State, PumpState::ReceivePackets(State)) &&
                PumpState::GuardRootTask(State, PumpState::WaitAssociations(State)) &&
                PumpState::GuardRootTask(State, PumpState::DrainAssociationFailures(State)));
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            State->PublishFailure(PumpState::ExceptionFailure(Error));
            (void)Close();
            State->FinishInput();
            co_await PumpState::WaitAssociations(State);
        }
        if (State->HasPendingAssociations())
        {
            State->FinishInput();
            co_await PumpState::WaitAssociations(State);
        }
        if (State->InputFailure.Failed() &&
            !Prism::Protocols::DatagramFailure::IsPeerClose(State->InputFailure))
            State->PublishFailure(State->InputFailure);
        (void)Close();
        const auto AssociationDrain = co_await PumpState::DrainRemaining(State);
        if (!AssociationDrain && !PumpState::IsRetryableDrainFailure(AssociationDrain.error()))
            State->PublishFailure(AssociationDrain.error());
        const auto CarrierDrain = co_await PumpState::DrainCarriers(State);
        if (!CarrierDrain)
            State->PublishFailure(CarrierDrain.error());
        ResourcesDrained_ = State->Running == 0 && State->Associations.empty() && State->CarriersRetired;
        if (State->Fatal.Failed())
            throw std::system_error(Prism::Fault::ToNative(State->Fatal));
        if (Prism::Protocols::DatagramFailure::IsPeerClose(State->InputFailure))
            throw std::system_error(Prism::Fault::ToNative(State->InputFailure));
    }

    auto DatagramSession::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Net::co_spawn(Options_.Executor, DrainOwned(shared_from_this()), Net::use_awaitable);
    }

    auto DatagramSession::DrainOwned(std::shared_ptr<DatagramSession> Owner)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Owner->Retired_)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (Owner->Draining_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        if (!Owner->State_)
        {
            if (Owner->Started_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            const auto Closed = Owner->Close();
            if (!Closed)
                co_return std::unexpected(Closed.error());
            Owner->ResourcesDrained_ = true;
            Owner->Retired_ = true;
            Owner->Completed_ = true;
            Owner->Options_.Lease.Release();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 离开作用域时释放排空进行中标志。 */
        struct DrainGuard final
        {
            bool& Active;

            ~DrainGuard()
            {
                Active = false;
            }
        };

        Owner->Draining_ = true;
        DrainGuard Guard{Owner->Draining_};
        auto State = Owner->State_;
        const auto Closed = Owner->Close();
        if (!Closed)
            co_return std::unexpected(Closed.error());
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        std::exception_ptr CarrierError;
        auto CarrierResult = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            CarrierResult = co_await PumpState::DrainCarriers(State);
        }
        catch (...)
        {
            CarrierError = std::current_exception();
        }
        if (CarrierError)
            co_return std::unexpected(PumpState::ExceptionFailure(std::move(CarrierError)));
        if (!CarrierResult)
        {
            if (PumpState::IsCallerCancellation(CarrierResult.error(), Cancellation))
                co_return std::unexpected(CarrierResult.error());
            State->PublishFailure(CarrierResult.error());
            co_return std::unexpected(State->Fatal);
        }
        const auto Completion = co_await PumpState::WaitCompletion(State);
        if (!Completion)
        {
            if (PumpState::IsCallerCancellation(Completion.error(), Cancellation))
                co_return std::unexpected(Completion.error());
            const auto Retried = State->Stop();
            if (!Retried)
            {
                State->PublishFailure(Retried.error());
                co_return std::unexpected(State->Fatal);
            }
            co_return std::unexpected(Completion.error());
        }
        if (Owner->Retired_)
        {
            if (State->Fatal.Failed())
                co_return std::unexpected(State->Fatal);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        std::exception_ptr Error;
        auto AssociationResult = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            AssociationResult = co_await PumpState::DrainRemaining(State);
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        if (Error)
            co_return std::unexpected(PumpState::ExceptionFailure(std::move(Error)));
        if (!AssociationResult)
        {
            if (PumpState::IsCallerCancellation(AssociationResult.error(), Cancellation))
                co_return std::unexpected(AssociationResult.error());
            if (PumpState::IsRetryableDrainFailure(AssociationResult.error()))
                co_return std::unexpected(AssociationResult.error());
            State->PublishFailure(AssociationResult.error());
            co_return std::unexpected(State->Fatal);
        }
        Owner->ResourcesDrained_ =
            State->Running == 0 && State->Associations.empty() && State->CarriersRetired;
        Owner->Retired_ = Owner->ResourcesDrained_ && Owner->Completed_;
        if (Owner->Retired_)
        {
            Owner->State_.reset();
            Owner->Options_.Lease.Release();
        }
        if (State->Fatal.Failed())
            co_return std::unexpected(State->Fatal);
        if (!Owner->Retired_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramSession::ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded) noexcept
        -> void
    {
        PendingUploadedBytes_ += Uploaded;
        PendingDownloadedBytes_ += Downloaded;
        ++PendingReportCount_;
        const auto PendingBytes = PendingUploadedBytes_ + PendingDownloadedBytes_;
        if (PendingReportCount_ < 64U && PendingBytes < 64U * 1024U)
            return;
        FlushReportBytes();
    }

    auto DatagramSession::FlushReportBytes() noexcept
        -> void
    {
        const auto Uploaded = std::exchange(PendingUploadedBytes_, 0U);
        const auto Downloaded = std::exchange(PendingDownloadedBytes_, 0U);
        PendingReportCount_ = 0U;
        if ((!Uploaded && !Downloaded) || !Options_.Services.ReportDatagram)
            return;
        auto Report = Report_;
        Report.UploadedBytes = Uploaded;
        Report.DownloadedBytes = Downloaded;
        Report.Kind = Prism::Foundation::TrafficEventKind::Bytes;
        try
        {
            Options_.Services.ReportDatagram(std::move(Report));
        }
        catch (...)
        {
        }
    }

    auto DatagramSession::RecordAsyncDrop(const std::size_t Count) noexcept
        -> void
    {
        AsyncDroppedDatagrams_.fetch_add(Count, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordAsyncUploaded(const std::uint64_t Bytes) noexcept
        -> void
    {
        AsyncUploadedBytes_.fetch_add(Bytes, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordAsyncDownloaded(const std::uint64_t Bytes) noexcept
        -> void
    {
        AsyncDownloadedBytes_.fetch_add(Bytes, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed())
            PumpState::PreserveFirst(Report_.Failure, Failure);
    }

    auto DatagramSession::Complete(std::exception_ptr Error) noexcept
        -> void
    {
        if (Completed_)
            return;
        Completed_ = true;
        Retired_ = ResourcesDrained_;
        auto State = State_;
        if (Error)
        {
            const auto Failure = PumpState::ExceptionFailure(Error);
            RecordFailure(Failure);
            if (State)
                State->PublishFailure(Failure);
        }
        if (Retired_)
            Options_.Lease.Release();
        const auto Uploaded = AsyncUploadedBytes_.exchange(0, std::memory_order_relaxed);
        const auto Downloaded = AsyncDownloadedBytes_.exchange(0, std::memory_order_relaxed);
        Report_.UploadedBytes += Uploaded;
        Report_.DownloadedBytes += Downloaded;
        PendingUploadedBytes_ += Uploaded;
        PendingDownloadedBytes_ += Downloaded;
        if (Uploaded != 0U || Downloaded != 0U)
            ++PendingReportCount_;
        Report_.DroppedDatagrams += AsyncDroppedDatagrams_.exchange(0, std::memory_order_relaxed);
        FlushReportBytes();
        if (State)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::NotifySignal(State->Completed);
            if (Failure.Failed())
            {
                State->CompletionWakeFailure = Failure;
                State->PublishFailure(Failure);
            }
        }
        if (Options_.Services.ReportDatagram)
        {
            try
            {
                Options_.Services.ReportDatagram(Report_);
            }
            catch (...)
            {
            }
        }
        if (Options_.Completed)
        {
            auto Completed = std::move(Options_.Completed);
            const auto OwnerExecutor = [this]() -> Net::any_io_executor
            {
                if (Options_.OwnerExecutor)
                {
                    return Options_.OwnerExecutor;
                }
                return Options_.Executor;
            }();
            try
            {
                Net::post(OwnerExecutor,
                    [Completed = std::move(Completed), Error]() mutable
                    {
                        try
                        {
                            Completed(Error);
                        }
                        catch (...)
                        {
                        }
                    });
            }
            catch (...)
            {
                Options_.Completed = std::move(Completed);
                if (State)
                    State->PublishFailure(PumpState::ExceptionFailure(std::current_exception()));
            }
        }
        if (Retired_)
            State_.reset();
    }
} // namespace Prism::Hysteria2
