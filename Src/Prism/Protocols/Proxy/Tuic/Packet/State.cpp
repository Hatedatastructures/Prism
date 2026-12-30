/**
 * @file State.cpp
 * @brief TUIC UDP 会话共享状态控制、提交与报告实现。
 */
#include <Prism/Protocols/Proxy/Tuic/Detail/PacketState.hpp>

namespace Prism::Tuic
{
    namespace
    {
        template <class StatePtr, class AssociationPtr>
        auto PostFinishAssociation(const StatePtr& Self, const AssociationPtr& Value,
            std::exception_ptr Error) noexcept
            -> void
        {
            try
            {
                Net::post(Self->Config.Executor,
                    [Self, Value, Error = std::move(Error)]() mutable
                    { Self->FinishAssociation(Value, std::move(Error)); });
            }
            catch (...)
            {
                Self->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            }
        }
    } // namespace

    auto DatagramSession::State::NotifyCancellationRetry(std::weak_ptr<State> Owner) noexcept
        -> void
    {
        const auto Root = Owner.lock();
        if (!Root)
            return;
        try
        {
            Root->CancellationFailures.fetch_add(1U, std::memory_order_release);
            (void)Root->RootStopped.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            Root->CancellationWakeFailure.Record(
                Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
            try
            {
                Root->RootStopped.close();
            }
            catch (...)
            {
            }
        }
    }

    auto DatagramSession::State::HasCancellationRetry() const noexcept
        -> bool
    {
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            if (!Value->Retired.load(std::memory_order_acquire) &&
                Value->CancellationFailed.load(std::memory_order_acquire))
                return true;
        }
        return false;
    }

    auto DatagramSession::State::ObserveCancellationWakeFailure() noexcept
        -> Prism::Fault::Failure
    {
        const auto Failure = CancellationWakeFailure.Load();
        if (Failure.Failed())
        {
            if (!CloseFailure)
                CloseFailure = Failure;
            RecordFailure(Failure);
        }
        return Failure;
    }

    auto DatagramSession::State::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Failure) && Report.Failure.Succeeded() &&
            Failure.Failed())
            Report.Failure = Failure;
    }

    auto DatagramSession::State::FatalFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::Blocked};
        RecordFailure(Failure);
        if (Fatal.Succeeded() || Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Fatal))
            Fatal = Failure;
        (void)Stop();
    }

    auto DatagramSession::State::QueueAssociationFailure(Prism::Fault::Failure Failure,
        const bool FatalValue) noexcept
        -> void
    {
        try
        {
            Net::post(Config.Executor,
                [Self = shared_from_this(), Failure, FatalValue]() mutable
                {
                    if (FatalValue)
                        Self->FatalFailure(Failure);
                    else
                        Self->RecordFailure(Failure);
                });
        }
        catch (...)
        {
            AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
        }
    }

    auto DatagramSession::State::Notify(Signal& Value) noexcept
        -> bool
    {
        const auto Failure = Prism::Protocols::DatagramFailure::NotifySignal(Value);
        if (Failure.Succeeded())
        {
            return true;
        }
        RecordFailure(Failure);
        if (Fatal.Succeeded())
        {
            Fatal = Failure;
        }
        return false;
    }

    auto DatagramSession::State::ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded,
        const bool Force) noexcept
        -> void
    {
        Report.UploadedBytes += Uploaded;
        Report.DownloadedBytes += Downloaded;
        PendingUploadedBytes += Uploaded;
        PendingDownloadedBytes += Downloaded;
        ++PendingReportCount;
        const auto PendingBytes = PendingUploadedBytes + PendingDownloadedBytes;
        if (!Force && PendingReportCount < 64U && PendingBytes < 64U * 1024U)
            return;
        FlushReportBytes();
    }

    auto DatagramSession::State::FlushReportBytes() noexcept
        -> void
    {
        const auto Uploaded = std::exchange(PendingUploadedBytes, 0U);
        const auto Downloaded = std::exchange(PendingDownloadedBytes, 0U);
        PendingReportCount = 0U;
        if ((!Uploaded && !Downloaded) || !Config.Report)
            return;
        auto Event = DatagramSessionReport{.AccountId = Config.AccountId,
            .UploadedBytes = Uploaded,
            .DownloadedBytes = Downloaded,
            .Metadata = Config.Metadata,
            .Kind = Prism::Foundation::TrafficEventKind::Bytes};
        try
        {
            Config.Report(std::move(Event));
        }
        catch (...)
        {
            if (!ReportDeliveryFailure)
                ReportDeliveryFailure =
                    Prism::Protocols::DatagramFailure::FromException(std::current_exception());
        }
    }

    auto DatagramSession::State::RequestReportFlush() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
            return;
        bool Expected = false;
        if (!ReportFlushArmed.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            return;
        try
        {
            Net::post(Config.Executor, [Self = shared_from_this()] { Self->ArmReportFlush(); });
        }
        catch (...)
        {
            ReportFlushArmed.store(false, std::memory_order_release);
        }
    }

    auto DatagramSession::State::ArmReportFlush() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
        {
            ReportFlushArmed.store(false, std::memory_order_release);
            return;
        }
        ReportTimer.expires_after(ReportFlushInterval);
        ReportTimer.async_wait(
            [Self = shared_from_this()](const boost::system::error_code& Error)
            {
                Self->ReportFlushArmed.store(false, std::memory_order_release);
                if (!Error)
                    Self->FlushAsyncReportBytes();
            });
    }

    auto DatagramSession::State::FlushAsyncReportBytes() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
            return;
        const auto Uploaded = AsyncUploadedBytes.exchange(0, std::memory_order_acq_rel);
        const auto Downloaded = AsyncDownloadedBytes.exchange(0, std::memory_order_acq_rel);
        if (Uploaded || Downloaded)
            ReportBytes(Uploaded, Downloaded, true);
    }

    auto DatagramSession::State::CompleteReport() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Reported.load(std::memory_order_acquire))
            return {};
        bool Expected = false;
        if (!ReportCallback.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }

        /** @brief 在报告回调结束时解除回调运行标记。 */
        struct CallbackGuard final
        {
            std::atomic<bool>& Running;

            ~CallbackGuard()
            {
                Running.store(false, std::memory_order_release);
            }
        } Callback{ReportCallback};

        Retired.store(true, std::memory_order_release);
        ReportSealed.store(true, std::memory_order_release);
        ReportTimer.cancel();
        Report.DroppedDatagrams += AsyncDroppedDatagrams.exchange(0, std::memory_order_relaxed);
        ReportBytes(AsyncUploadedBytes.exchange(0, std::memory_order_acq_rel),
            AsyncDownloadedBytes.exchange(0, std::memory_order_acq_rel), true);
        if (Report.Failure.Succeeded() && CloseFailure)
            RecordFailure(*CloseFailure);
        Report.Kind = Prism::Foundation::TrafficEventKind::Completed;
        if (Config.Report)
        {
            try
            {
                Config.Report(Report);
            }
            catch (...)
            {
                if (!ReportDeliveryFailure)
                    ReportDeliveryFailure =
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception());
            }
        }
        Reported.store(true, std::memory_order_release);
        return {};
    }

    auto DatagramSession::State::Stop() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Retired.load(std::memory_order_acquire) || Stopping)
            return {};
        Stopping = true;
        Closing.store(true, std::memory_order_release);
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            const auto Failure = Value->AsyncCloseFailure.Load();
            if (Failure.Failed())
            {
                if (!CloseFailure)
                    CloseFailure = Failure;
                RecordFailure(Failure);
            }
            const auto Closed = StopAssociation(Value);
            if (!Closed)
                Prism::Protocols::DatagramFailure::PreservePrimary(Result, Closed.error());
        }
        FinishInput();
        if (!ControlsAccepted)
        {
            try
            {
                const auto Canceled = Datagram->Cancel();
                const auto Closed = Datagram->Close();
                if (!Canceled)
                    Prism::Protocols::DatagramFailure::PreservePrimary(Result, Canceled.error());
                if (!Closed)
                    Prism::Protocols::DatagramFailure::PreservePrimary(Result, Closed.error());
                if (Canceled && Closed)
                    ControlsAccepted = true;
            }
            catch (...)
            {
                if (Result)
                    Result = std::unexpected(
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
            }
        }
        Stopping = false;
        if (!Notify(Changed) && Result)
            Result = std::unexpected(Fatal);
        if (!Result && !Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Result.error()) &&
            !CloseFailure)
            CloseFailure = Result.error();
        return Result;
    }

    auto DatagramSession::State::StopAssociation(const std::shared_ptr<Association>& Value) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Value->Stop(weak_from_this());
    }

    auto DatagramSession::State::FinishInput() noexcept
        -> void
    {
        if (InputFinished.load(std::memory_order_acquire))
            return;
        InputFinished = true;
        const auto Deadline = std::chrono::steady_clock::now() + TerminalGrace;
        const auto DeadlineTicks = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Deadline.time_since_epoch()).count());
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            Value->InputDeadlineTicks.store(DeadlineTicks, std::memory_order_release);
            try
            {
                Value->Inputs.close();
            }
            catch (...)
            {
                RecordFailure(Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
            }
            try
            {
                Net::post(Value->Timer.get_executor(), [Value] { (void)Value->Timer.cancel(); });
            }
            catch (...)
            {
                RecordFailure(Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
            }
        }
        (void)Notify(Changed);
    }

    auto DatagramSession::State::Submit(ReceivedDatagram Packet)
        -> void
    {
        auto Found = Associations.find(Packet.AssocId);
        if (Found == Associations.end())
        {
            if (Associations.size() >= AssociationLimit)
            {
                ++Report.DroppedDatagrams;
                RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                return;
            }
            std::shared_ptr<Association> Value;
            try
            {
                const auto AssociationExecutor = SelectAssociationExecutor();
                if (!AssociationExecutor)
                {
                    ++Report.DroppedDatagrams;
                    RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                    return;
                }
                Value = std::make_shared<Association>(*AssociationExecutor, Packet.AssocId);
                Found = Associations.emplace(Packet.AssocId, Value).first;
                Value->Running = true;
                ++Running;
                auto Self = shared_from_this();
                Net::co_spawn(*AssociationExecutor, RunAssociation(Self, Value),
                    Net::bind_cancellation_slot(Value->Cancellation.slot(),
                        [Self, Value](std::exception_ptr Error) noexcept
                        { PostFinishAssociation(Self, Value, std::move(Error)); }));
            }
            catch (...)
            {
                if (Found != Associations.end())
                {
                    auto Expected = Association::StartPhase::Pending;
                    if (Value->Phase.compare_exchange_strong(Expected, Association::StartPhase::Aborted,
                            std::memory_order_acq_rel))
                    {
                        Value->Running = false;
                        Associations.erase(Found);
                        --Running;
                    }
                    else
                    {
                        Value->StartUnknown = true;
                        ++UnknownStarts;
                    }
                }
                ++Report.DroppedDatagrams;
                FatalFailure(Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                return;
            }
        }
        auto Value = Found->second;
        if (Value->Closing.load(std::memory_order_acquire))
        {
            ++Report.DroppedDatagrams;
            const auto Failure = Value->OpenFailure.Load();
            RecordFailure(
                [&]() -> Prism::Fault::Failure
                {
                    if (Failure.Failed())
                    {
                        return Prism::Fault::Failure{Failure};
                    }
                    return {Prism::Fault::Code::ResourceUnavailable};
                }());
            return;
        }
        if (!Value->Inputs.try_send(boost::system::error_code{}, std::move(Packet)))
        {
            ++Report.DroppedDatagrams;
            const auto Failure = Value->OpenFailure.Load();
            RecordFailure(
                [&]() -> Prism::Fault::Failure
                {
                    if (Failure.Failed())
                    {
                        return Prism::Fault::Failure{Failure};
                    }
                    return {Prism::Fault::Code::ResourceUnavailable};
                }());
        }
    }

    auto DatagramSession::State::SelectAssociationExecutor() noexcept
        -> std::optional<Net::any_io_executor>
    {
        if (!Config.AssociationExecutors || Config.AssociationExecutors->empty())
        {
            if (!Prism::Protocols::IsUsableQuicExecutor(Config.Executor))
                return std::nullopt;
            return Config.Executor;
        }
        const auto Placement =
            Prism::Protocols::SelectUsableQuicSlot(Config.AssociationExecutors, NextAssociationExecutor++);
        if (!Placement)
            return std::nullopt;
        NextAssociationExecutor = Placement->Offset + 1U;
        return Placement->Executor;
    }

    auto DatagramSession::State::FinishAssociation(const std::shared_ptr<Association>& Value,
        std::exception_ptr Error) noexcept
        -> void
    {
        if (!Value->Running)
            return;
        Value->Running = false;
        AsyncDroppedDatagrams.fetch_add(Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel),
            std::memory_order_relaxed);
        const auto OpenFailure = Value->OpenFailure.Load();
        if (OpenFailure.Failed())
        {
            if (Value->OpenThrew)
                FatalFailure(OpenFailure);
            else
                RecordFailure(OpenFailure);
        }
        AsyncDroppedDatagrams.fetch_add(Value->DiscardedReplies.exchange(0U, std::memory_order_acq_rel),
            std::memory_order_relaxed);
        const auto ClosedFailure = Value->AsyncCloseFailure.Load();
        if (ClosedFailure.Failed())
        {
            if (!CloseFailure)
                CloseFailure = ClosedFailure;
            RecordFailure(ClosedFailure);
        }
        if (Running != 0)
            --Running;
        if (Value->StartUnknown)
        {
            Value->StartUnknown = false;
            if (UnknownStarts != 0U)
                --UnknownStarts;
        }
        if (Error)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::FromException(std::move(Error));
            if (!Value->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                RecordFailure(Failure);
        }
        if (Value->Retired.load(std::memory_order_acquire) && !Stopping &&
            Value->PendingReplies->load(std::memory_order_acquire) == 0U)
        {
            const auto Found = Associations.find(Value->Id);
            if (Found != Associations.end() && Found->second == Value)
                Associations.erase(Found);
        }
        else if (!Value->Retired.load(std::memory_order_acquire))
        {
            FatalFailure(
                [&]() -> Prism::Fault::Failure
                {
                    if (Fatal.Failed())
                    {
                        return Prism::Fault::Failure{Fatal};
                    }
                    return {Prism::Fault::Code::Blocked};
                }());
        }
        (void)Notify(Changed);
    }

    auto DatagramSession::State::EnqueueReply(const std::shared_ptr<Association>& Owner, Reply Value)
        -> void
    {
        if (!Owner || Owner->Closing.load(std::memory_order_acquire))
        {
            AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        Value.Reservation = std::make_shared<ReplyReservation>(Owner->PendingReplies);
        boost::system::error_code Error;
        if (Owner->Replies.try_send(Error, std::move(Value)))
            return;
        AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
    }

    auto DatagramSession::State::IsCurrent(const std::shared_ptr<Association>& Value) const
        -> bool
    {
        const auto Found = Associations.find(Value->Id);
        return Found != Associations.end() && Found->second == Value;
    }

} // namespace Prism::Tuic
