/** @file ActTrans.cpp @brief carrier view 与真实退休 owner 实现。 */
#include <Prism/Runtime/ActTrans.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <cstdio>
#include <functional>
#include <memory>
#include <system_error>
#include <type_traits>
#include <utility>

namespace Prism::Runtime
{
    template <class Carrier>
    auto ActTrans::Resource::View(ActTrans::Kind Type)
        -> std::expected<std::shared_ptr<Carrier>, ActTrans::Failure>
    {
        if (!Views.Enter())
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        Prism::Lifecycle::DrainReservation Reservation(Views);
        std::shared_ptr<Carrier> Native;
        if constexpr (std::is_same_v<Carrier, Prism::IoCarrier>)
        {
            if (Type == Kind::Inbound)
            {
                if (Value.Inbound)
                    Native = Value.Inbound;
                else
                    Native = Value.Outbound;
            }
            else
            {
                if (Value.Outbound)
                    Native = Value.Outbound;
                else
                    Native = Value.Inbound;
            }
        }
        else if constexpr (std::is_same_v<Carrier, Prism::Contract::DgramSess>)
            Native = Value.Datagram;
        else
            Native = Value.Mux;
        auto Pin = std::make_shared<ViewPin>(shared_from_this(), std::move(Reservation));
        return std::shared_ptr<Carrier>(std::move(Pin), Native.get());
    }

    template <class Carrier>
    auto ActTrans::LoadView(Kind Type) const
        -> std::shared_ptr<Carrier>
    {
        auto Value = Current_[static_cast<std::size_t>(Type)].load();
        if (!Value)
            return {};
        auto Result = Value->View<Carrier>(Type);
        if (!Result)
            return {};
        return std::move(*Result);
    }

    template <class Carrier>
    auto ActTrans::Store(Kind Type, ActiveTransportSnapshot Input, const CarrDomain& Domain)
        -> std::expected<std::shared_ptr<Carrier>, Failure>
    {
        if (!Input.Inbound && !Input.Outbound && !Input.Datagram && !Input.Mux)
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        const auto NativeActivity = ActivityOf(Input);
        if (!NativeActivity)
        {
            RetainRejectedInput(Domain, std::move(Input), Failure{Prism::Fault::Code::InvalidArgument});
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto InputExecutor = CarrierExecutorOf(Input, NativeActivity);
        if (!InputExecutor || InputExecutor != NativeActivity->Executor())
        {
            RetainRejectedInput(Domain, std::move(Input), Failure{Prism::Fault::Code::InvalidArgument});
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto NativeDomain = CarrDomain::Create(NativeActivity->Executor(), NativeActivity);
        if (!NativeDomain)
        {
            RetainRejectedInput(Domain, std::move(Input), NativeDomain.error());
            return std::unexpected(NativeDomain.error());
        }
        if (Domain.Executor() != NativeDomain->Executor() || Domain.Activity() != NativeActivity)
        {
            auto Held = std::make_shared<Resource>(*NativeDomain, std::move(Input));
            Held->Storage->Retain(Held);
            Held->Reject();
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Candidate = std::make_shared<Resource>(Domain, std::move(Input));
        const auto Owner = ReserveResource(Candidate, Domain);
        if (!Owner)
        {
            if (Owner.error().Code == Prism::Fault::Code::ResourceUnavailable)
            {
                Candidate->Storage->Retain(Candidate);
                Candidate->Reject();
            }
            return std::unexpected(Owner.error());
        }
        if (*Owner == Candidate)
            Candidate->Storage->Retain(Candidate);
        auto View = (*Owner)->View<Carrier>(Type);
        if (!View)
            return std::unexpected(View.error());
        Current_[static_cast<std::size_t>(Type)].store(*Owner);
        if (Closing_.load())
        {
            (*Owner)->Reject();
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        return std::move(*View);
    }

    auto ActTrans::OwnerKindOf(const ActiveTransportSnapshot& Value) noexcept
        -> OwnerKind
    {
        if (Value.Mux)
            return OwnerKind::Mux;
        if (Value.Datagram)
            return OwnerKind::Datagram;
        return OwnerKind::Stream;
    }

    ActTrans::Resource::Resource(CarrDomain Domain, ActiveTransportSnapshot Value)
        : DomainExecutor(Domain.Executor()), Context(Prism::Executor::IoCtxOwner::Find(DomainExecutor)),
          Storage(Prism::Executor::IoCtxOwner::Storage(DomainExecutor)),
          Reclaimer(Prism::Executor::ExecReaper::Create(Net::make_strand(DomainExecutor))),
          Activity(Domain.Activity()), OwnerType(ActTrans::OwnerKindOf(Value)), Views(Reclaimer),
          Completion(Reclaimer), Value(std::move(Value))
    {
        if (Completion.Enter())
            CompletionReservation.emplace(Completion);
        if (this->Value.Inbound)
            Identity = this->Value.Inbound.get();
        if (this->Value.Outbound)
            Identity = this->Value.Outbound.get();
        if (this->Value.Datagram)
            Identity = this->Value.Datagram.get();
        if (this->Value.Mux)
            Identity = this->Value.Mux.get();
    }

    ActTrans::Resource::Delivery::Delivery(std::shared_ptr<Resource> Value) : Owner(std::move(Value))
    {
    }

    ActTrans::Resource::Delivery::Delivery(Delivery&& Other) noexcept : Owner(std::move(Other.Owner))
    {
    }

    ActTrans::Resource::Delivery::~Delivery()
    {
        if (!Owner || Invoked)
            return;
        Owner->Queued.store(false);
        Owner->Fail({Prism::Fault::Code::Blocked}, true);
    }

    auto ActTrans::Resource::Delivery::operator()()
        -> void
    {
        Invoked = true;
        Owner->Queued.store(false);
        Owner->Execute();
    }

    ActTrans::Resource::RetirementCompletion::RetirementCompletion(std::shared_ptr<Resource> Value)
        : Owner(std::move(Value))
    {
    }

    ActTrans::Resource::RetirementCompletion::RetirementCompletion(
        RetirementCompletion&& Other) noexcept
        : Owner(std::move(Other.Owner))
    {
    }

    ActTrans::Resource::RetirementCompletion::~RetirementCompletion()
    {
        if (!Owner)
            return;
        Owner->Retiring.store(false);
        if (!Owner->ContentsReleased.load(std::memory_order_acquire))
            Owner->CloseDelivered = false;
        if (!Invoked)
            Owner->Fail({Prism::Fault::Code::Blocked}, true);
        const bool ContentsReleased = Owner->ContentsReleased.load(std::memory_order_acquire);
        const bool HasFailure = Owner->Error().Failed();
        const bool RetryRequested =
            Owner->RetirementRetryRequested.exchange(false, std::memory_order_acq_rel);
        const bool HistoricalFailure = Owner->HistoricalRetirementFailure.load(std::memory_order_acquire);
        if (!ContentsReleased || HasFailure)
            std::fprintf(stderr, "completion probe: kind=%d released=%d error=%d historical=%d invoked=%d\n",
                         static_cast<int>(Owner->OwnerType), static_cast<int>(ContentsReleased),
                         static_cast<int>(Owner->Error().Code), static_cast<int>(HistoricalFailure),
                         static_cast<int>(Invoked));
        if (ContentsReleased && (!HasFailure || !HistoricalFailure || RetryRequested))
        {
            Owner->RetirementHeld.store(false, std::memory_order_release);
            Owner->FinishRetirement();
            return;
        }
        if (!ContentsReleased && !HasFailure)
            Owner->Fail({Prism::Fault::Code::Blocked}, !Owner->Reclaimer->CanDispatch());
        // 完成本次失败尝试以便 Finalize 返回错误；owner 仍留在 CloseStore 等待重试。
        Owner->RetirementHeld.store(true, std::memory_order_release);
        Owner->Completion.Block();
        Owner->CompletionReservation.reset();
        Owner->Completion.Seal();
        Owner->Storage->Retain(Owner);
        Owner->Storage->Collect();
    }

    auto ActTrans::Resource::RetirementCompletion::operator()(std::exception_ptr Fatal)
        -> void
    {
        Invoked = true;
        if (Fatal)
        {
            Owner->Fail({Prism::Fault::Code::IoError});
            std::rethrow_exception(Fatal);
        }
    }

    auto ActTrans::Resource::Matches(const Resource& Other) const
        -> bool
    {
        return Identity == Other.Identity && OwnerType == Other.OwnerType &&
            DomainExecutor == Other.DomainExecutor && Activity == Other.Activity;
    }

    auto ActTrans::Resource::CanAcceptView() const noexcept
        -> bool
    {
        return !Closing.load() && !Releasing.load() && !CancelRequested.load(std::memory_order_acquire) &&
            !Retired.load() && !Error().Failed();
    }

    auto ActTrans::Resource::RequestRetirement()
        -> void
    {
        if (RetirementHeld.exchange(false, std::memory_order_acq_rel))
            RetirementRetryRequested.store(true, std::memory_order_release);
        if (ExecutionProhibited.load() || Retired.load() || Queued.exchange(true))
            return;
        Storage->Retain(shared_from_this());
        const auto Posted = Reclaimer->Post(Delivery(shared_from_this()));
        if (!Posted)
            Fail(Posted.error(), true);
    }

    auto ActTrans::Resource::Fail(Failure Error, const bool DispatchUnavailable) noexcept
        -> void
    {
        if (DispatchUnavailable)
            this->DispatchUnavailable.store(true, std::memory_order_release);
        (void)FailureState.TrySet(Error);
        Completion.Block();
        Storage->Retain(shared_from_this());
    }

    auto ActTrans::Resource::Error() const noexcept
        -> Failure
    {
        return FailureState.Load();
    }

    auto ActTrans::Resource::Close()
        -> void
    {
        Closing.store(true);
        Views.Seal();
        RequestRetirement();
    }

    auto ActTrans::Resource::MarkCancelRequested() noexcept
        -> void
    {
        Views.Seal();
        CancelRequested.store(true, std::memory_order_release);
        CloseRedeliveryRequested.store(true, std::memory_order_release);
        if (!Error().Failed())
        {
            RequestRetirement();
        }
    }

    auto ActTrans::Resource::Reject()
        -> void
    {
        Rejecting.store(true, std::memory_order_release);
        Closing.store(true);
        Releasing.store(true);
        Views.Seal();
        if (!Error().Failed())
        {
            RequestRetirement();
        }
    }

    auto ActTrans::Resource::Release()
        -> void
    {
        Releasing.store(true);
        Views.Seal();
        if (!Error().Failed())
        {
            RequestRetirement();
        }
    }

    auto ActTrans::Resource::Execute()
        -> void
    {
        if (Retired.load())
            return;
        if (CloseRedeliveryRequested.exchange(false, std::memory_order_acq_rel))
            CloseDelivered = false;
        if (Rejecting.load(std::memory_order_acquire) || CancelRequested.load(std::memory_order_acquire))
        {
            // Cancel 只中断在途 I/O；owner 的 Close/Drain 仍等正式关闭阶段。
            (void)CancelValue();
        }
        if (Closing.load() && !CloseDelivered)
        {
            const auto Closed = CloseValue();
            if (!Closed)
            {
                // 取消已经封止 carrier 准入；这不是物理退休的终态失败。
                if (Closed.error().Code != Prism::Fault::Code::Canceled)
                {
                    std::fprintf(stderr, "close probe: kind=%d code=%d native=%d\n",
                                 static_cast<int>(OwnerType), static_cast<int>(Closed.error().Code),
                                 Closed.error().Native.value());
                    Fail(Closed.error(), !Reclaimer->CanDispatch());
                    return;
                }
            }
            else
            {
                CloseDelivered = true;
            }
        }
        if (!Releasing.load() || Retiring.exchange(true))
            return;
        RetirementCompletion Completion(shared_from_this());
        try
        {
            auto Operation = Retire(shared_from_this());
            Net::co_spawn(Reclaimer->Executor(), std::move(Operation), std::move(Completion));
        }
        catch (const std::system_error& Error)
        {
            Completion.Invoked = true;
            Retiring.store(false, std::memory_order_release);
            Fail(Prism::Fault::FromNative(Error.code()), !Reclaimer->CanDispatch());
        }
        catch (...)
        {
            Completion.Invoked = true;
            Retiring.store(false, std::memory_order_release);
            Fail({Prism::Fault::Code::IoError}, !Reclaimer->CanDispatch());
        }
    }

    auto ActTrans::Resource::Retire(std::shared_ptr<Resource> Self)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Self->HistoricalRetirementFailure.store(Self->Error().Failed(), std::memory_order_release);
        if (Self->ContentsReleased.load())
            co_return;
        if (!Self->Activity)
        {
            Self->Fail({Prism::Fault::Code::Blocked});
            co_return;
        }
        auto Borrowers = co_await Self->Views.Drain();
        if (!Borrowers)
        {
            std::fprintf(stderr, "borrowers probe: kind=%d code=%d active=%zu\n",
                         static_cast<int>(Self->OwnerType), static_cast<int>(Borrowers.error().Code),
                         Self->Views.Active());
            Self->Fail(Borrowers.error(), !Self->Reclaimer->CanDispatch());
            co_return;
        }
        // 装饰器仍持旧 inner view 时不能 Seal 公共底层；先等这些真正借用退出。
        Self->Activity->Seal();
        auto Operations = co_await Self->Activity->Drain();
        if (!Self->Activity->IsRetired())
        {
            int ErrorCode = 0;
            int NativeCode = 0;
            Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            if (!Operations)
            {
                Failure = Operations.error();
                ErrorCode = static_cast<int>(Failure.Code);
                NativeCode = Failure.Native.value();
            }
            std::fprintf(stderr, "activity probe: kind=%d code=%d native=%d\n",
                         static_cast<int>(Self->OwnerType), ErrorCode, NativeCode);
            const bool AlreadyReportedCloseFailure =
                Self->Closing.load(std::memory_order_acquire) && Self->Error().Failed();
            if (!AlreadyReportedCloseFailure && Failure.Code != Prism::Fault::Code::Canceled)
            {
                Self->CancelRequested.store(true, std::memory_order_release);
                (void)Self->CancelValue();
            }
            Self->Fail(Failure, !Self->Reclaimer->CanDispatch());
            co_return;
        }
        // 物理退休与历史错误独立：保留错误报告，但及时释放已退出的实物。
        if (!Operations && Operations.error().Code != Prism::Fault::Code::Canceled)
            (void)Self->FailureState.TrySet(Operations.error());
        Self->Value = {};
        Self->Activity.reset();
        Self->ContentsReleased.store(true);
    }

    auto ActTrans::Resource::FinishRetirement() noexcept
        -> void
    {
        CompletionReservation.reset();
        Completion.Seal();
        Retired.store(true);
        Storage->Collect();
    }

    auto ActTrans::Resource::CloseValue()
        -> std::expected<void, Failure>
    {
        if (Value.Mux)
        {
            Value.Mux->Close();
        }
        if (Value.Datagram)
        {
            Value.Datagram->Close();
        }
        std::expected<void, Failure> Result;
        if (Value.Inbound)
        {
            const auto Closed = CloseStream(Value.Inbound);
            if (!Closed)
                Result = std::unexpected(Closed.error());
        }
        if (Value.Outbound)
        {
            const auto Closed = CloseStream(Value.Outbound);
            if (!Closed && Result)
                Result = std::unexpected(Closed.error());
        }
        return Result;
    }

    auto ActTrans::Resource::CancelValue()
        -> std::expected<void, Failure>
    {
        if (CancelDelivered)
            return {};
        if (Value.Mux)
        {
            Value.Mux->Cancel();
            CancelDelivered = true;
            return {};
        }
        if (Value.Datagram)
        {
            Value.Datagram->Cancel();
            CancelDelivered = true;
            return {};
        }

        std::expected<void, Failure> Result;
        if (Value.Inbound && !InboundCancelDelivered)
        {
            const auto Canceled = Value.Inbound->Cancel();
            if (Canceled)
            {
                InboundCancelDelivered = true;
            }
            else
            {
                std::fprintf(stderr, "cancel probe: kind=%d code=%d native=%d\n", static_cast<int>(OwnerType),
                             static_cast<int>(Canceled.error().Code), Canceled.error().Native.value());
                (void)FailureState.TrySet(Canceled.error());
                Storage->Retain(shared_from_this());
                Result = std::unexpected(Canceled.error());
            }
        }
        if (Value.Outbound && !OutboundCancelDelivered)
        {
            const auto Canceled = Value.Outbound->Cancel();
            if (Canceled)
            {
                OutboundCancelDelivered = true;
            }
            else
            {
                (void)FailureState.TrySet(Canceled.error());
                Storage->Retain(shared_from_this());
                if (Result)
                    Result = std::unexpected(Canceled.error());
            }
        }
        CancelDelivered =
            (!Value.Inbound || InboundCancelDelivered) && (!Value.Outbound || OutboundCancelDelivered);
        return Result;
    }

    auto ActTrans::Resource::CloseStream(const Prism::SharedIoCarrier& Stream)
        -> std::expected<void, Failure>
    {
        const auto Close = Stream->Close();
        if (!Close)
            return std::unexpected(Close.error());
        return {};
    }

    auto ActTrans::Resource::IsRetired() const noexcept
        -> bool
    {
        return Retired.load();
    }

    auto ActTrans::Resource::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return DispatchUnavailable.load(std::memory_order_acquire);
    }

    auto ActTrans::StoreInbound(Prism::SharedIoCarrier Value, const CarrDomain& Domain)
        -> std::expected<Prism::SharedIoCarrier, Failure>
    {
        return StoreStream(Kind::Inbound, std::move(Value), Domain);
    }

    auto ActTrans::StoreOutbound(Prism::SharedIoCarrier Value, const CarrDomain& Domain)
        -> std::expected<Prism::SharedIoCarrier, Failure>
    {
        return StoreStream(Kind::Outbound, std::move(Value), Domain);
    }

    auto ActTrans::StoreDatagram(std::shared_ptr<Prism::Contract::DgramSess> Value,
                                         const CarrDomain& Domain)
        -> std::expected<std::shared_ptr<Prism::Contract::DgramSess>, Failure>
    {
        return Store<Prism::Contract::DgramSess>(Kind::Datagram, {{}, {}, std::move(Value), {}},
                                                       Domain);
    }

    auto ActTrans::StoreMux(std::shared_ptr<Prism::Contract::MuxSession> Value,
                                    const CarrDomain& Domain)
        -> std::expected<std::shared_ptr<Prism::Contract::MuxSession>, Failure>
    {
        return Store<Prism::Contract::MuxSession>(Kind::Mux, {{}, {}, {}, std::move(Value)}, Domain);
    }

    auto ActTrans::LoadInbound() const
        -> Prism::SharedIoCarrier
    {
        return LoadView<Prism::IoCarrier>(Kind::Inbound);
    }

    auto ActTrans::LoadOutbound() const
        -> Prism::SharedIoCarrier
    {
        return LoadView<Prism::IoCarrier>(Kind::Outbound);
    }

    auto ActTrans::Load() const
        -> ActiveTransportSnapshot
    {
        return {LoadInbound(), LoadOutbound(), LoadView<Prism::Contract::DgramSess>(Kind::Datagram),
                LoadView<Prism::Contract::MuxSession>(Kind::Mux)};
    }

    auto ActTrans::RequestClose()
        -> std::expected<void, Failure>
    {
        Closing_.store(true);
        std::expected<void, Failure> Result;
        constexpr std::array Types{OwnerKind::Mux, OwnerKind::Datagram, OwnerKind::Stream};
        for (const auto Type : Types)
        {
            const auto Requested = RequestCloseOwners(Type);
            if (!Requested && Result)
                Result = std::unexpected(Requested.error());
        }
        return Result;
    }

    auto ActTrans::MarkCancelRequested() noexcept
        -> void
    {
        Closing_.store(true, std::memory_order_release);
        for (auto& Slot : Slots_)
        {
            if (auto Value = Slot.load())
                Value->MarkCancelRequested();
        }
    }

    auto ActTrans::Finalize()
        -> Net::awaitable<std::expected<void, Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Result = RequestClose();
        constexpr std::array Types{OwnerKind::Mux, OwnerKind::Datagram, OwnerKind::Stream};
        for (const auto Type : Types)
        {
            const auto Retired = co_await FinalizeOwners(Type);
            const bool HasUnretired = HasUnretiredOwner(Type);
            if (HasUnretired)
            {
                int ErrorCode = 0;
                Failure RetirementFailure{Prism::Fault::Code::Blocked};
                if (!Retired)
                {
                    RetirementFailure = Retired.error();
                    ErrorCode = static_cast<int>(RetirementFailure.Code);
                }
                int Pending = 0;
                if (HasUnretiredOwner(Type))
                {
                    Pending = 1;
                }
                std::fprintf(stderr, "retirement probe: kind=%d error=%d pending=%d\n",
                             static_cast<int>(Type), ErrorCode, Pending);
                co_return std::unexpected(RetirementFailure);
            }
            if (!Retired && Result)
                Result = std::unexpected(Retired.error());
        }
        for (auto& Current : Current_)
            Current.store({});
        for (auto& Slot : Slots_)
            Slot.store({});
        co_return Result;
    }

    auto ActTrans::IsRetired() const noexcept
        -> bool
    {
        for (const auto& Slot : Slots_)
        {
            const auto Value = Slot.load();
            if (Value && !Value->IsRetired())
                return false;
        }
        return true;
    }

    auto ActTrans::HasUnretiredOwner(const OwnerKind Type) const noexcept
        -> bool
    {
        for (const auto& Slot : Slots_)
        {
            const auto Value = Slot.load();
            if (Value && Value->OwnerType == Type && !Value->IsRetired())
                return true;
        }
        return false;
    }

    auto ActTrans::HasOwner(const OwnerKind Type) const
        -> bool
    {
        for (const auto& Slot : Slots_)
        {
            auto Value = Slot.load();
            if (Value && Value->OwnerType == Type)
                return true;
        }
        return false;
    }

    auto ActTrans::RequestCloseOwners(const OwnerKind Type)
        -> std::expected<void, Failure>
    {
        std::expected<void, Failure> Result;
        const bool WaitForRoot = Type == OwnerKind::Stream &&
            (HasUnretiredOwner(OwnerKind::Mux) || HasUnretiredOwner(OwnerKind::Datagram));
        for (auto& Slot : Slots_)
        {
            auto Value = Slot.load();
            if (!Value || Value->OwnerType != Type)
                continue;
            // 协议根与底层载体在各自执行器上关闭，Finalize 在根排空后再关闭载体。
            if (WaitForRoot)
                Value->Views.Seal();
            else
                Value->Close();
            if (Value->Error().Failed() && Result)
                Result = std::unexpected(Value->Error());
        }
        return Result;
    }

    auto ActTrans::FinalizeOwners(const OwnerKind Type)
        -> Net::awaitable<std::expected<void, Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        for (auto& Slot : Slots_)
        {
            auto Value = Slot.load();
            if (!Value || Value->OwnerType != Type)
                continue;
            Value->Close();
        }
        for (auto& Slot : Slots_)
        {
            auto Value = Slot.load();
            if (!Value || Value->OwnerType != Type)
                continue;
            Value->Release();
        }
        std::expected<void, Failure> Result;
        for (auto& Slot : Slots_)
        {
            auto Value = Slot.load();
            if (!Value || Value->OwnerType != Type)
                continue;
            auto Retired = co_await Value->Completion.Drain();
            auto Error = Value->Error();
            if (!Retired || Error.Failed())
            {
                int BarrierCode = 0;
                if (!Retired)
                {
                    BarrierCode = static_cast<int>(Retired.error().Code);
                }
                std::fprintf(stderr, "drain probe: kind=%d barrier=%d error=%d active=%zu\n",
                             static_cast<int>(Type), BarrierCode, static_cast<int>(Error.Code),
                             Value->Completion.Active());
            }
            if (!Retired && Error.Succeeded())
                Error = Retired.error();
            if (Error.Code == Prism::Fault::Code::Canceled && Value->IsRetired())
                Error = {};
            if (Error.Failed() && Result)
                Result = std::unexpected(Error);
        }
        co_return Result;
    }

    auto ActTrans::ActivityOf(const ActiveTransportSnapshot& Value)
        -> std::shared_ptr<Prism::Contract::CarrAct>
    {
        if (Value.Inbound)
            return Value.Inbound->Activity();
        if (Value.Outbound)
            return Value.Outbound->Activity();
        if (Value.Datagram)
            return Value.Datagram->Activity();
        if (Value.Mux)
            return Value.Mux->Activity();
        return {};
    }

    auto
    ActTrans::CarrierExecutorOf(const ActiveTransportSnapshot& Value,
                                        const std::shared_ptr<Prism::Contract::CarrAct>& Activity)
        -> Net::any_io_executor
    {
        if (Value.Inbound)
            return Value.Inbound->Executor();
        if (Value.Outbound)
            return Value.Outbound->Executor();
        if (Activity)
            return Activity->Executor();
        return {};
    }

    auto ActTrans::RetainRejectedInputOn(const CarrDomain& Domain, ActiveTransportSnapshot Input,
                                                 const Failure Error)
        -> void
    {
        auto Held = std::make_shared<Resource>(Domain, std::move(Input));
        Held->ExecutionProhibited.store(true);
        Held->Storage->Retain(Held);
        Held->Fail(Error);
    }

    auto ActTrans::RetainRejectedInput(const CarrDomain& Domain, ActiveTransportSnapshot Input,
                                               const Failure Error)
        -> void
    {
        const auto Activity = ActivityOf(Input);
        const auto Executor = CarrierExecutorOf(Input, Activity);
        const auto HoldingDomain = CarrDomain::Create(Executor, {});
        if (HoldingDomain)
        {
            RetainRejectedInputOn(*HoldingDomain, std::move(Input), Error);
            return;
        }
        RetainRejectedInputOn(Domain, std::move(Input), Error);
    }

    auto ActTrans::StoreStream(const Kind Type, Prism::SharedIoCarrier Value,
                                       const CarrDomain& Domain)
        -> std::expected<Prism::SharedIoCarrier, Failure>
    {
        ActiveTransportSnapshot Input;
        if (Type == Kind::Inbound)
            Input.Inbound = Value;
        else
            Input.Outbound = Value;
        return Store<Prism::IoCarrier>(Type, std::move(Input), Domain);
    }

    auto ActTrans::ReserveResource(const std::shared_ptr<Resource>& Candidate,
                                           const CarrDomain& Domain)
        -> std::expected<std::shared_ptr<Resource>, Failure>
    {
        const auto First = std::hash<const void*>{}(Candidate->Identity) % Slots_.size();
        for (std::size_t Offset = 0; Offset < Slots_.size(); ++Offset)
        {
            auto& Slot = Slots_[(First + Offset) % Slots_.size()];
            auto Existing = Slot.load();
            while (true)
            {
                if (Existing && Existing->Identity == Candidate->Identity)
                {
                    if (!Existing->Matches(*Candidate))
                        return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
                    if (!Existing->CanAcceptView())
                    {
                        const auto Error = Existing->Error();
                        if (Error.Failed())
                            return std::unexpected(Error);
                        return std::unexpected(Failure{Prism::Fault::Code::Canceled});
                    }
                    return Existing;
                }
                if (Existing && !Existing->IsRetired())
                    break;
                if (Slot.compare_exchange_weak(Existing, Candidate, std::memory_order_acq_rel,
                                               std::memory_order_acquire))
                    return Candidate;
            }
        }
        return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
    }
}
