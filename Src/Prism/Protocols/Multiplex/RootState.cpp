/**
 * @file RootState.cpp
 * @brief Mux root 共享状态、子流取消及资源退休辅助实现。
 */
#include <Prism/Protocols/Multiplex/Root/State.hpp>

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Multiplex/Root/Child.hpp>
#include <Prism/Protocols/Multiplex/Root/Retirement.hpp>
#include <Prism/Protocols/Multiplex/Root/Session.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Mux::Detail
{
    RootState::RootState(Prism::SharedIoTransport Transport, RootOpts Value)
        : Inbound(std::move(Transport)), Options(std::move(Value)),
          Executor(Prism::Executor::MakeNewStrand(Inbound->Executor())),
          Children(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)),
          Loops(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)), Lifetime(Loops->Reclaimer()),
          DrainGate(std::make_shared<Net::experimental::concurrent_channel<void(boost::system::error_code)>>(
              Executor, 1))
    {
        (void)DrainGate->try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto RootState::ReserveChildRetirementSlot() noexcept
        -> std::optional<std::size_t>
    {
        if (!FreeChildRetirementSlot)
        {
            if (ChildRetirementSlots.size() >= Options.MaxStreams)
                return {};
            try
            {
                ChildRetirementSlots.emplace_back();
                const auto Index = ChildRetirementSlots.size() - 1U;
                ChildRetirementSlots[Index].Reserved = true;
                return Index;
            }
            catch (const std::bad_alloc&)
            {
                return {};
            }
            catch (const std::length_error&)
            {
                return {};
            }
        }
        const auto Index = *FreeChildRetirementSlot;
        FreeChildRetirementSlot = ChildRetirementSlots[Index].NextFree;
        ChildRetirementSlots[Index].NextFree.reset();
        ChildRetirementSlots[Index].Reserved = true;
        return Index;
    }

    auto RootState::ReleaseChildRetirementSlot(std::size_t Index) noexcept
        -> void
    {
        if (Index >= ChildRetirementSlots.size())
            return;
        auto& Slot = ChildRetirementSlots[Index];
        if (!Slot.Reserved)
            return;
        Slot.Retained.reset();
        Slot.Reserved = false;
        Slot.NextFree = FreeChildRetirementSlot;
        FreeChildRetirementSlot = Index;
    }

    [[nodiscard]] auto RootState::HasOutstandingChildRetirement() const noexcept
        -> bool
    {
        for (const auto& Slot : ChildRetirementSlots)
            if (Slot.Reserved)
                return true;
        return false;
    }

    auto RootState::RetainChildUntilRootRetired(std::shared_ptr<ChildState> Child) noexcept
        -> void
    {
        if (!Child || !Child->RetirementSlot || *Child->RetirementSlot >= ChildRetirementSlots.size())
            return;
        const auto Index = *Child->RetirementSlot;
        auto& Slot = ChildRetirementSlots[Index];
        if (!Slot.Reserved || Slot.Retained)
            return;
        Child->RetirementSlot.reset();
        Child->Root.reset();
        Slot.Retained = std::move(Child);
    }

    auto RootState::RequestCancel() noexcept
        -> void
    {
        auto Expected = RunPhase::AcceptingCancellation;
        if (!Phase.compare_exchange_strong(Expected, RunPhase::CancellationRequested,
                std::memory_order_acq_rel) &&
            Expected != RunPhase::CancellationRequested)
            return;
        ExitStatus.store(Prism::Fault::Code::Canceled);
        if (Started.load(std::memory_order_acquire))
        {
            RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        Stop();
    }

    [[nodiscard]] auto RootState::IsClosingNormally() const noexcept
        -> bool
    {
        const auto Current = Phase.load(std::memory_order_acquire);
        return Stopping.load(std::memory_order_acquire) && Current != RunPhase::CancellationRequested &&
            Current != RunPhase::ResourcesRetired;
    }

    [[nodiscard]] auto RootState::IsExplicitlyCanceled() const noexcept
        -> bool
    {
        return Phase.load(std::memory_order_acquire) == RunPhase::CancellationRequested ||
            ExitStatus.load(std::memory_order_acquire) == Prism::Fault::Code::Canceled;
    }

    [[nodiscard]] auto RootState::IsExpectedRetirementCancellation(const Prism::Fault::Failure& Failure,
        bool Retired) const noexcept
        -> bool
    {
        return IsClosingNormally() && Retired && Failure.Code == Prism::Fault::Code::Canceled;
    }

    [[nodiscard]] auto RootState::PublishRunOutcome() noexcept
        -> bool
    {
        auto Expected = RunPhase::AcceptingCancellation;
        if (Phase.compare_exchange_strong(Expected, RunPhase::OutcomePublished, std::memory_order_acq_rel))
            return false;
        return Expected == RunPhase::CancellationRequested;
    }

    auto RootState::RecordTerminalFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        const auto Stored = TerminalFailure.TrySet(Failure);
        (void)Stored;
    }

    [[nodiscard]] auto RootState::FailureFromException(std::exception_ptr Failure) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Failure), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }

    [[nodiscard]] auto RootState::DrainTaskScope(const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Scope)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        std::expected<void, Prism::Fault::Failure> Drained;
        try
        {
            Drained = co_await Scope->Drain();
        }
        catch (...)
        {
            Drained = std::unexpected(FailureFromException(std::current_exception()));
        }
        const auto Stats = Scope->Stats();
        const bool PhysicallyRetired = Stats.Active == 0U && !Stats.DrainBlocked;
        const bool ExpectedCancellation = IsClosingNormally() && !Drained &&
            Drained.error().Code == Prism::Fault::Code::Canceled && PhysicallyRetired;
        if (!Drained && !ExpectedCancellation)
            RecordTerminalFailure(Drained.error());
        if (PhysicallyRetired)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (!Drained)
            co_return std::unexpected(Drained.error());
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
    }

    auto RootState::ReleaseResources()
        -> bool
    {
        if (ResourcesRetired.load())
            return true;
        // 唯一物理释放 owner：并发 Drain 或 Run 最终化只能有一个调用者真正清空资源。
        bool Expected = false;
        if (!ReleaseInProgress.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
            return ResourcesRetired.load(std::memory_order_acquire);
        if (Lifetime.Active() != 0U || Lifetime.IsBlocked() || HasOutstandingChildRetirement())
        {
            ReleaseInProgress.store(false, std::memory_order_release);
            return false;
        }
        Phase.store(RunPhase::ResourcesRetired, std::memory_order_release);
        Admission = {};
        Lease.Release();
        ParentStreamLease.Release();
        for (auto& Slot : ChildRetirementSlots)
        {
            if (Slot.Retained && StreamCatalogOwner && StreamCatalogOwner->IsAvailable())
            {
                const Prism::Contract::Ingress::StreamIdentity Identity{Metadata.TaskIdentity.SessionId,
                    Metadata.TaskIdentity.WorkerId, Metadata.TaskIdentity.Generation,
                    Slot.Retained->Identity.StreamId};
                if (!StreamCatalogOwner->Retire(Identity))
                    StreamCatalogOwner->Disable();
            }
            if (Slot.Retained)
                Slot.Retained->Lease.Release();
            Slot.Retained.reset();
            Slot.Reserved = false;
        }
        Options.Services = {};
        Options.Admission = {};
        Options.GenerationUseState.reset();
        Options.Observe = {};
        StreamCatalogOwner.reset();
        StreamResetOwners.clear();
        EngineControl.reset();
        Inbound.reset();
        GenerationLease = {};
        if (const auto Owner = CreateOwner.lock())
            Owner->OnMuxRootRetired();
        CreateOwner.reset();
        ResourcesRetired.store(true, std::memory_order_release);
        ResourcesReadyForFinalization.store(false, std::memory_order_release);
        ReleaseInProgress.store(false, std::memory_order_release);
        if (const auto Owner = RetirementOwner.lock())
            Owner->Retire(TerminalFailure.Load());
        return true;
    }

    auto RootState::Stop() noexcept
        -> void
    {
        if (Stopping.exchange(true))
            return;
        auto Self = shared_from_this();
        try
        {
            Net::dispatch(Executor, [Self] { Self->StopOnExecutor(); });
        }
        catch (const boost::system::system_error& Error)
        {
            RecordTerminalFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            RecordTerminalFailure(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto RootState::StopOnExecutor() noexcept
        -> void
    {
        Stopping.store(true);
        const bool H2Closing = EngineControl && SelectedWire == Mode::H2Mux;
        if (H2Closing)
        {
            const auto Closed = EngineControl->RequestClose();
            if (!Closed)
                RecordTerminalFailure(Closed.error());
        }
        (void)Children->Cancel();
        if (EngineControl && !H2Closing)
        {
            const auto Closed = EngineControl->RequestClose();
            if (!Closed)
                RecordTerminalFailure(Closed.error());
        }
        else if (!EngineControl)
        {
            try
            {
                const auto Canceled = Inbound->Cancel();
                if (!Canceled)
                    RecordTerminalFailure(Canceled.error());
                const auto Closed = Inbound->Close();
                if (!Closed)
                    RecordTerminalFailure(Closed.error());
            }
            catch (const boost::system::system_error& Error)
            {
                RecordTerminalFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
            }
            catch (const std::system_error& Error)
            {
                RecordTerminalFailure(Prism::Fault::FromNative(Error.code()));
            }
            catch (...)
            {
                RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
        }
    }

    [[nodiscard]] auto ControlFailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Exception), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }

    auto RecordControlResult(const std::shared_ptr<Prism::Fault::FailState>& Owner,
        const std::expected<void, Prism::Fault::Failure>& Result,
        const std::shared_ptr<RootState>& Root) noexcept
        -> void
    {
        if (Result)
            return;
        if (Root && !(Root->IsClosingNormally() && Result.error().Code == Prism::Fault::Code::Canceled))
            Root->RecordTerminalFailure(Result.error());
        if (Owner)
            (void)Owner->TrySet(Result.error());
    }

    auto RecordControlException(const std::shared_ptr<Prism::Fault::FailState>& Owner,
        std::exception_ptr Exception, const std::shared_ptr<RootState>& Root) noexcept
        -> void
    {
        if (!Exception)
            return;
        const auto Failure = ControlFailureFromException(std::move(Exception));
        if (Root && !(Root->IsClosingNormally() && Failure.Code == Prism::Fault::Code::Canceled))
            Root->RecordTerminalFailure(Failure);
        if (Owner)
            (void)Owner->TrySet(Failure);
    }

    auto ChildState::Cancel() noexcept
        -> void
    {
        if (Retired.load(std::memory_order_acquire))
            return;
        bool FirstCancel = false;
        if (!CancelIssued.compare_exchange_strong(FirstCancel, true, std::memory_order_acq_rel))
            return;
        ExplicitCancellation.store(true, std::memory_order_release);
        if (Root && Root->IsClosingNormally())
            NormalCloseCancellation.store(true, std::memory_order_release);
        try
        {
            Cancellation.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            RecordControlException(ControlFailure, std::current_exception(), Root);
        }
        if (StartGate)
        {
            StartGate->close();
            StartGate.reset();
        }
        if (Root && Root->StreamCatalogOwner)
        {
            const Prism::Contract::Ingress::StreamIdentity StreamIdentity{
                Root->Metadata.TaskIdentity.SessionId, Root->Metadata.TaskIdentity.WorkerId,
                Root->Metadata.TaskIdentity.Generation, Identity.StreamId};
            if (!Root->StreamCatalogOwner->MarkDraining(StreamIdentity))
                Root->StreamCatalogOwner->Disable();
        }
        if (Reset)
        {
            try
            {
                const auto ResetResult = Reset();
                if (ControlFailure)
                    RecordControlResult(ControlFailure, ResetResult, Root);
                else if (!ResetResult && Root)
                    Root->RecordTerminalFailure(ResetResult.error());
            }
            catch (...)
            {
                RecordControlException(ControlFailure, std::current_exception(), Root);
            }
        }
        // Reset/Cancel 的失败只保留 first cause，最终关闭仍必须独立尝试。
        CancelAndClose(Inbound, ControlFailure, Root);
        if (Outbound != Inbound)
            CancelAndClose(Outbound, ControlFailure, Root);
    }

    auto PreserveRootDrainFailure(Prism::Fault::Failure& Primary, const Prism::Fault::Failure& Next) noexcept
        -> void
    {
        if (Next.Failed() &&
            (!Primary.Failed() ||
                (Primary.Code == Prism::Fault::Code::Canceled && Next.Code != Prism::Fault::Code::Canceled)))
        {
            Primary = Next;
        }
    }

    auto DrainRootEngine(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<RootEngineDrainReceipt>
    {
        RootEngineDrainReceipt Receipt;
        if (!State->EngineControl)
            co_return Receipt;
        try
        {
            const auto Drained = co_await State->EngineControl->Drain();
            Receipt.Retired = State->EngineControl->IsRetired();
            if (!Drained && !State->IsExpectedRetirementCancellation(Drained.error(), Receipt.Retired))
            {
                Receipt.Failure = Drained.error();
            }
            else if (!Receipt.Retired)
                Receipt.Failure = {Prism::Fault::Code::Blocked};
        }
        catch (...)
        {
            Receipt.Failure = ControlFailureFromException(std::current_exception());
            Receipt.Retired = State->EngineControl->IsRetired();
        }
        if (State->IsExpectedRetirementCancellation(Receipt.Failure, Receipt.Retired))
            Receipt.Failure = {};
        Receipt.H2Retired = State->SelectedWire == Mode::H2Mux && Receipt.Retired;
        if (Receipt.Failure.Failed())
            State->RecordTerminalFailure(Receipt.Failure);
        co_return Receipt;
    }

    auto DrainRootCarrier(const std::shared_ptr<RootState>& State, bool CoveredByEngine)
        -> Net::awaitable<RootCarrierDrainReceipt>
    {
        RootCarrierDrainReceipt Receipt;
        if (CoveredByEngine)
        {
            Receipt.Retired = true;
            co_return Receipt;
        }
        const auto Carrier = State->Inbound->Activity();
        if (!Carrier)
        {
            Receipt.Failure = {Prism::Fault::Code::Blocked};
            co_return Receipt;
        }
        Carrier->Seal();
        try
        {
            const auto Drained = co_await Carrier->Drain();
            if (!Drained)
                Receipt.Failure = Drained.error();
        }
        catch (...)
        {
            Receipt.Failure = ControlFailureFromException(std::current_exception());
        }
        Receipt.Retired = Carrier->IsRetired();
        if (State->IsExpectedRetirementCancellation(Receipt.Failure, Receipt.Retired))
            Receipt.Failure = {};
        if (!Receipt.Retired && !Receipt.Failure.Failed())
            Receipt.Failure = {Prism::Fault::Code::Blocked};
        co_return Receipt;
    }

    auto FinalizeRootRunResources(std::shared_ptr<RootState> State,
        std::expected<void, Prism::Fault::Failure> Result)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (State->ResourcesReadyForFinalization.exchange(false, std::memory_order_acq_rel))
        {
            try
            {
                boost::system::error_code GateError;
                co_await State->DrainGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));

                /** @brief 离开作用域时归还根会话收尾门控。 */
                struct FinalizeRelease final
                {
                    /** @brief 持有待归还的根排空门控通道。 */
                    std::shared_ptr<Net::experimental::concurrent_channel<void(boost::system::error_code)>>
                        Gate;

                    /** @brief 归还根排空门控令牌。 */
                    ~FinalizeRelease() noexcept
                    {
                        if (Gate)
                            (void)Gate->try_send(boost::system::error_code{});
                    }
                } Release{State->DrainGate};

                if (GateError)
                {
                    throw boost::system::system_error(GateError);
                }
                co_await Net::dispatch(State->Executor, Net::use_awaitable);
                if (!State->ReleaseResources())
                {
                    const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
                    State->RecordTerminalFailure(Failure);
                    if (Result)
                        Result = std::unexpected(Failure);
                }
            }
            catch (...)
            {
                const auto Failure = RootState::FailureFromException(std::current_exception());
                State->RecordTerminalFailure(Failure);
                if (Result)
                    Result = std::unexpected(Failure);
            }
        }
        const auto Peer = State->PeerReadFailure.Load();
        if (Result && Peer.Failed())
        {
            co_return std::unexpected(Peer);
        }
        co_return Result;
    }

    [[nodiscard]] auto IsExpectedRootRunCancellation(const std::shared_ptr<RootState>& State,
        const std::expected<void, Prism::Fault::Failure>& Result) noexcept
        -> bool
    {
        return State && !Result && Result.error().Code == Prism::Fault::Code::Canceled &&
            State->IsClosingNormally();
    }

    auto RecordHttp2RunFailure(const std::shared_ptr<RootState>& State,
        Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!State || (State->IsClosingNormally() && Failure.Code == Prism::Fault::Code::Canceled))
        {
            return;
        }
        State->RecordTerminalFailure(Failure);
    }
} // namespace Prism::Mux::Detail
