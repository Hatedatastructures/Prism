/** @file Registry.cpp @brief registry 有界记录快照的 typed 更新入口。 */
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/Session/Registry/AccountRetire.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <memory>
#include <new>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    [[nodiscard]] auto RegistryExceptionFailure(std::exception_ptr Error) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Error), Prism::Fault::Code::Blocked,
            Prism::Fault::Code::Blocked);
    }

    auto RecordFirstFailure(std::optional<Prism::Fault::Failure>& First,
        const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed() && !First)
            First = Failure;
    }

    [[nodiscard]] auto AwaitRetirementSafely(
        const std::shared_ptr<Prism::Runtime::Detail::SessionRegistryEntry>& Entry)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        try
        {
            co_return co_await Prism::Runtime::Detail::Retirement::AwaitRetirement(Entry);
        }
        catch (...)
        {
            co_return std::unexpected(RegistryExceptionFailure(std::current_exception()));
        }
    }
} // namespace

namespace Prism::Runtime
{
    SessionRegistry::Registration::Registration(Registration&& Other) noexcept
        : State_(std::move(Other.State_)), Entry_(std::move(Other.Entry_)), Id_(Other.Id_),
          Active_(Other.Active_)
    {
        Other.Id_ = 0;
        Other.Active_ = false;
    }

    auto SessionRegistry::Registration::operator=(Registration&& Other) noexcept -> Registration&
    {
        if (this != &Other)
        {
            Reset();
            State_ = std::move(Other.State_);
            Entry_ = std::move(Other.Entry_);
            Id_ = Other.Id_;
            Active_ = Other.Active_;
            Other.Id_ = 0;
            Other.Active_ = false;
        }
        return *this;
    }

    SessionRegistry::Registration::~Registration()
    {
        Reset();
    }

    auto SessionRegistry::Registration::Reset() noexcept
        -> void
    {
        if (!Active_ || !State_)
        {
            return;
        }
        Active_ = false;
        SessionRegistry::Storage::RetireRecord(State_, Entry_);
        Detail::Retirement::AcknowledgeRetirement(Entry_);
        SessionRegistry::Storage::EraseRetired(State_, Id_, Entry_);
        State_.reset();
        Entry_.reset();
        Id_ = 0;
    }

    auto SessionRegistry::Registration::Update(SessionInfo Info)
        -> bool
    {
        if (!Active_ || !State_ || Info.Id != Id_)
        {
            return false;
        }
        return SessionRegistry::Update(State_, Storage::UpdateRequest{Entry_, Id_, std::move(Info)});
    }

    SessionRegistry::Registration::Registration(std::shared_ptr<State> StateValue, const std::uint64_t Id,
        std::shared_ptr<EntryState> EntryValue) noexcept
        : State_(std::move(StateValue)), Entry_(std::move(EntryValue)), Id_(Id), Active_(true)
    {
    }

    SessionRegistry::SessionRegistry() : State_(std::make_shared<State>()), StreamCatalog_(State_)
    {
    }

    auto SessionRegistry::SetErrorHook(ErrorHook Hook)
        -> void
    {
        State_->OnError = std::move(Hook);
    }

    auto SessionRegistry::SetMetricsHook(MetricsHook Hook)
        -> void
    {
        State_->OnMetrics = std::move(Hook);
    }

    auto SessionRegistry::Update(const std::shared_ptr<State>& StateValue, Storage::UpdateRequest Request)
        -> bool
    {
        return Storage::Update(StateValue, std::move(Request));
    }

    auto SessionRegistry::Register(SessionInfo Info, std::shared_ptr<SessionControl> Control)
        -> Registration
    {
        if (!Control || Storage::AccountRegistrationDenied(State_, Info))
            return {};

        const auto Id = Info.Id;
        const auto Executor = Control->Executor();
        if (!Executor)
            return {};
        std::shared_ptr<EntryState> Entry;
        auto Published = false;
        try
        {
            Entry = std::make_shared<EntryState>(Control, *Executor);
            {
                auto& Shard = State_->Records.ShardFor(Id);
                std::unique_lock Lock(Shard.Gate);
                if (Storage::AccountRegistrationDenied(State_, Info))
                {
                    Lock.unlock();
                    RollbackRegistration(Id, Entry, false);
                    return {};
                }
                const auto Existing = Shard.Entries.find(Id);
                if (Existing != Shard.Entries.end())
                {
                    const auto& OldEntry = Existing->second.Entry;
                    const auto SafeToReuse = OldEntry->Removed.load(std::memory_order_acquire) &&
                        OldEntry->RetirementAcknowledged.load(std::memory_order_acquire);
                    if (!SafeToReuse)
                        return {};
                }
                Shard.Entries.insert_or_assign(Id, Record{Info, Entry});
            }
            const auto Installed = Storage::InstallHooks(State_, Id, Entry);
            if (!Installed || Storage::AccountRegistrationDenied(State_, Info))
            {
                RollbackRegistration(Id, Entry, false);
                return {};
            }
            Entry->RegistrationPublished.store(true, std::memory_order_release);
            Storage::CountPublished(State_, Entry);
            Published = true;
            if (Storage::AccountRegistrationDenied(State_, Info) ||
                Entry->Removed.load(std::memory_order_acquire))
            {
                RollbackRegistration(Id, Entry, true);
                return {};
            }
            return Registration(State_, Id, std::move(Entry));
        }
        catch (...)
        {
            RollbackRegistration(Id, Entry, Published);
            return {};
        }
    }

    auto SessionRegistry::StageRegistration(SessionInfo Info, std::shared_ptr<SessionControl> Control)
        -> bool
    {
        if (!Control || Storage::AccountRegistrationDenied(State_, Info))
            return false;

        const auto Id = Info.Id;
        const auto Executor = Control->Executor();
        if (!Executor)
            return false;
        std::shared_ptr<EntryState> Entry;
        try
        {
            Entry = std::make_shared<EntryState>(Control, *Executor);
            auto& Shard = State_->Records.ShardFor(Id);
            {
                std::unique_lock Lock(Shard.Gate);
                if (Storage::AccountRegistrationDenied(State_, Info))
                {
                    Lock.unlock();
                    RollbackRegistration(Id, Entry, false);
                    return false;
                }
                const auto Existing = Shard.Entries.find(Id);
                if (Existing != Shard.Entries.end())
                {
                    const auto& OldEntry = Existing->second.Entry;
                    const auto SafeToReuse = OldEntry->Removed.load(std::memory_order_seq_cst) &&
                        OldEntry->RetirementAcknowledged.load(std::memory_order_acquire);
                    if (!SafeToReuse)
                        return false;
                }
                Shard.Entries.insert_or_assign(Id, Record{Info, Entry});
            }
            if (Storage::AccountRegistrationDenied(State_, Info))
            {
                RollbackRegistration(Id, Entry, false);
                return false;
            }
            return true;
        }
        catch (...)
        {
            RollbackRegistration(Id, Entry, false);
            return false;
        }
    }

    auto SessionRegistry::CommitRegistration(const std::uint64_t Id)
        -> Registration
    {
        const auto Found = State_->Records.FindCopy(Id);
        if (!Found)
            return {};
        const auto Entry = Found->Entry;
        if (!Entry || Entry->Removed.load(std::memory_order_seq_cst) ||
            Entry->RegistrationPublished.load(std::memory_order_seq_cst))
            return {};

        auto Published = false;
        try
        {
            if (Storage::AccountRegistrationDenied(State_, Found->Info))
            {
                RollbackRegistration(Id, Entry, false);
                return {};
            }
            const auto Installed = Storage::InstallHooks(State_, Id, Entry);
            if (!Installed || Storage::AccountRegistrationDenied(State_, Found->Info))
            {
                RollbackRegistration(Id, Entry, false);
                return {};
            }
            auto Expected = false;
            if (!Entry->RegistrationPublished.compare_exchange_strong(Expected, true,
                    std::memory_order_seq_cst))
                return {};
            Storage::CountPublished(State_, Entry);
            Published = true;
            if (Storage::AccountRegistrationDenied(State_, Found->Info) ||
                Entry->Removed.load(std::memory_order_seq_cst))
            {
                RollbackRegistration(Id, Entry, true);
                return {};
            }
            return Registration(State_, Id, Entry);
        }
        catch (...)
        {
            RollbackRegistration(Id, Entry, Published);
            return {};
        }
    }

    auto SessionRegistry::RollbackRegistration(const std::uint64_t Id,
        const std::shared_ptr<EntryState>& Entry, const bool Published) noexcept
        -> void
    {
        if (!Entry)
            return;
        Storage::RetireRecord(State_, Entry);
        if (Published)
            Detail::Retirement::AcknowledgeRetirement(Entry);
        else
            Detail::Retirement::AcknowledgeRejectedRegistration(Entry);
        Storage::EraseRetired(State_, Id, Entry);
    }

    auto SessionRegistry::Remove(const std::uint64_t Id)
        -> bool
    {
        const auto Found = State_->Records.FindCopy(Id);
        return Found && Storage::IsPublished(Found->Entry) && Storage::RetireRecord(State_, Found->Entry);
    }

    auto SessionRegistry::Cancel(const std::uint64_t Id)
        -> bool
    {
        const auto Found = State_->Records.FindCopy(Id);
        if (!Found)
            return false;
        const auto Control = Storage::GetActiveControl(Found->Entry);
        if (!Control)
            return false;
        return static_cast<bool>(Control->Cancel());
    }

    auto SessionRegistry::CancelAndDrain(const std::uint64_t Id)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Found = State_->Records.FindCopy(Id);
        if (!Found)
            co_return std::expected<void, Prism::Fault::Failure>{};
        const auto Entry = Found->Entry;
        const auto Removed = Entry->Removed.load(std::memory_order_seq_cst);
        const auto Published = Entry->RegistrationPublished.load(std::memory_order_seq_cst);
        if (!Removed && !Published)
            co_return std::expected<void, Prism::Fault::Failure>{};
        const auto Control = Storage::GetActiveControl(Entry);
        if (!Control)
        {
            if (Removed)
                co_return co_await AwaitRetirementSafely(Entry);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        std::optional<Prism::Fault::Failure> FirstFailure;
        try
        {
            const auto Cancelled = Control->Cancel();
            if (!Cancelled)
                RecordFirstFailure(FirstFailure, Cancelled.error());
        }
        catch (...)
        {
            RecordFirstFailure(FirstFailure, RegistryExceptionFailure(std::current_exception()));
        }

        auto DrainedSuccessfully = false;
        try
        {
            const auto Drained = co_await Control->Drain();
            DrainedSuccessfully = static_cast<bool>(Drained);
            if (!Drained)
                RecordFirstFailure(FirstFailure, Drained.error());
        }
        catch (...)
        {
            RecordFirstFailure(FirstFailure, RegistryExceptionFailure(std::current_exception()));
        }
        if (DrainedSuccessfully)
        {
            const auto Retired = co_await AwaitRetirementSafely(Entry);
            if (!Retired)
                RecordFirstFailure(FirstFailure, Retired.error());
        }
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto SessionRegistry::CancelAccountAndDrain(const Prism::AccountId Account,
        const Prism::Account::AccountRuntimeIdentity Runtime)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Detail::AccountRetire::CancelAndDrain(State_, Account, Runtime);
    }

    auto SessionRegistry::ReleaseAccountRuntimeGate(const Prism::AccountId Account,
        const Prism::Account::AccountRuntimeIdentity Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Detail::AccountRetire::ReleaseGate(State_, Account, Runtime);
    }

    auto SessionRegistry::CancelAll()
        -> std::size_t
    {
        std::vector<std::shared_ptr<SessionControl>> Controls;
        State_->Records.ForEach(
            [&Controls](std::uint64_t, const Record& RecordValue)
            {
                if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
                {
                    Controls.push_back(std::move(Control));
                }
            });
        std::size_t Count = 0;
        for (const auto& Control : Controls)
        {
            if (Control->Cancel())
                ++Count;
        }
        return Count;
    }

    auto SessionRegistry::BeginShutdown() noexcept
        -> void
    {
        State_->ShuttingDown.store(true, std::memory_order_seq_cst);
    }

    auto SessionRegistry::RequestShutdown() noexcept
        -> void
    {
        BeginShutdown();
        std::vector<std::shared_ptr<SessionControl>> Controls;
        try
        {
            State_->Records.ForEach(
                [&Controls](std::uint64_t, const Record& RecordValue)
                {
                    if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
                    {
                        Controls.push_back(std::move(Control));
                    }
                });
        }
        catch (...)
        {
            return;
        }
        for (const auto& Control : Controls)
        {
            try
            {
                (void)Control->CancelForShutdown();
            }
            catch (...)
            {
            }
        }
    }

    auto SessionRegistry::Find(const std::uint64_t Id, SessionInfo& Out) const
        -> bool
    {
        const auto Found = State_->Records.FindCopy(Id);
        if (!Found || !Storage::IsPublished(Found->Entry))
            return false;
        Out = Found->Info;
        return true;
    }

    auto SessionRegistry::FindStream(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
        -> Prism::Contract::Ingress::StreamCatalogLookup
    {
        return StreamCatalog_.Find(Identity);
    }

    auto SessionRegistry::ListStreams(const Prism::Contract::Ingress::StreamListRequest& Request) const
        -> Prism::Contract::Ingress::StreamCatalogPage
    {
        return StreamCatalog_.List(Request);
    }

    auto SessionRegistry::ResetStreamAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return StreamCatalog_.ResetAndDrain(std::move(Request));
    }

    auto SessionRegistry::Size() const
        -> std::size_t
    {
        return State_->ActiveCount.load(std::memory_order_acquire);
    }

    auto SessionRegistry::PendingRemovals() const noexcept
        -> std::size_t
    {
        std::size_t Count = 0;
        State_->Records.ForEach(
            [&Count](std::uint64_t, const Record& RecordValue)
            {
                if (RecordValue.Entry->Removed.load(std::memory_order_seq_cst))
                    ++Count;
            });
        return Count;
    }

    auto SessionRegistry::Snapshot() const
        -> std::shared_ptr<const MapT>
    {
        auto Result = std::make_shared<MapT>();
        State_->Records.ForEach(
            [&Result](const std::uint64_t Id, const Record& RecordValue)
            {
                if (Storage::IsPublished(RecordValue.Entry))
                    Result->emplace(Id, RecordValue.Info);
            });
        return Result;
    }

    auto SessionRegistry::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        std::vector<std::shared_ptr<SessionControl>> Controls;
        State_->Records.ForEach(
            [&Controls](std::uint64_t, const Record& RecordValue)
            {
                if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
                {
                    Controls.push_back(std::move(Control));
                }
            });
        for (const auto& Control : Controls)
        {
            auto Result = co_await Control->Drain();
            if (!Result)
                co_return Result;
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto SessionRegistry::Shutdown()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        BeginShutdown();
        std::vector<std::shared_ptr<SessionControl>> Controls;
        State_->Records.ForEach(
            [&Controls](std::uint64_t, const Record& RecordValue)
            {
                if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
                {
                    Controls.push_back(std::move(Control));
                }
            });
        for (const auto& Control : Controls)
        {
            (void)Control->CancelForShutdown();
        }
        auto Result = co_await Drain();
        if (!Result)
            co_return Result;
        Storage::ClearRecords(State_);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Runtime

namespace Prism::Runtime::Detail
{
    auto Retirement::AcknowledgeRetirement(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (!Entry || !Entry->RegistrationPublished.load(std::memory_order_acquire))
        {
            return;
        }
        PublishRetirementReceipt(Entry);
    }

    auto Retirement::AcknowledgeRejectedRegistration(
        const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (!Entry || Entry->RegistrationPublished.load(std::memory_order_acquire))
        {
            return;
        }
        PublishRetirementReceipt(Entry);
    }

    auto Storage::IsPublished(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> bool
    {
        return Entry && Entry->RegistrationPublished.load(std::memory_order_acquire) &&
            !Entry->Removed.load(std::memory_order_acquire);
    }

    auto Storage::GetActiveControl(const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> std::shared_ptr<SessionControl>
    {
        if (!IsPublished(Entry))
        {
            return {};
        }
        auto Control = Entry->Control.load(std::memory_order_seq_cst);
        if (!Control || !IsPublished(Entry))
        {
            return {};
        }
        return Control;
    }

    auto Storage::IsAccountRuntimeDenied(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::uint64_t Account, const Prism::Account::AccountRuntimeIdentity& Runtime)
        -> bool
    {
        if (StateValue->DeniedAccountRuntimeCount.load(std::memory_order_acquire) == 0U)
        {
            return false;
        }
        const auto Denied = StateValue->DeniedAccountRuntimes.load(std::memory_order_acquire);
        return Denied->contains(AccountRuntimeKey{Account, Runtime});
    }

    auto Storage::DenyAccountRuntime(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::uint64_t Account, const Prism::Account::AccountRuntimeIdentity& Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Account == 0U || !Runtime.IsValid())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        try
        {
            const AccountRuntimeKey Key{Account, Runtime};
            while (true)
            {
                auto Current = StateValue->DeniedAccountRuntimes.load(std::memory_order_seq_cst);
                if (Current->contains(Key))
                {
                    return {};
                }
                auto Next = std::make_shared<DeniedAccountRuntimeSet>(*Current);
                Next->insert(Key);
                std::shared_ptr<const DeniedAccountRuntimeSet> Published(std::move(Next));
                if (StateValue->DeniedAccountRuntimes.compare_exchange_weak(Current, Published,
                        std::memory_order_seq_cst))
                {
                    StateValue->DeniedAccountRuntimeCount.fetch_add(1U, std::memory_order_release);
                    return {};
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
    }

    auto Storage::RemoveAccountRuntimeDenial(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::uint64_t Account, const Prism::Account::AccountRuntimeIdentity& Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Account == 0U || !Runtime.IsValid())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        try
        {
            const AccountRuntimeKey Key{Account, Runtime};
            while (true)
            {
                auto Current = StateValue->DeniedAccountRuntimes.load(std::memory_order_seq_cst);
                if (!Current->contains(Key))
                {
                    return {};
                }
                auto Next = std::make_shared<DeniedAccountRuntimeSet>(*Current);
                Next->erase(Key);
                std::shared_ptr<const DeniedAccountRuntimeSet> Published(std::move(Next));
                if (StateValue->DeniedAccountRuntimes.compare_exchange_weak(Current, Published,
                        std::memory_order_seq_cst))
                {
                    StateValue->DeniedAccountRuntimeCount.fetch_sub(1U, std::memory_order_release);
                    return {};
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
    }

    auto Storage::CountPublished(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (!StateValue || !Entry || Entry->Removed.load(std::memory_order_acquire))
        {
            return;
        }
        if (!Entry->CountedActive.exchange(true, std::memory_order_acq_rel))
        {
            StateValue->ActiveCount.fetch_add(1U, std::memory_order_release);
            if (Entry->Removed.load(std::memory_order_acquire) &&
                Entry->CountedActive.exchange(false, std::memory_order_acq_rel))
            {
                StateValue->ActiveCount.fetch_sub(1U, std::memory_order_release);
            }
        }
    }

    auto Storage::RetireRecord(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> bool
    {
        return RetireRecord({}, Entry);
    }

    auto Storage::RetireRecord(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> bool
    {
        if (!Entry || Entry->Removed.exchange(true, std::memory_order_seq_cst))
        {
            return false;
        }
        if (StateValue && Entry->CountedActive.exchange(false, std::memory_order_acq_rel))
        {
            StateValue->ActiveCount.fetch_sub(1U, std::memory_order_release);
        }
        Entry->Control.store(std::shared_ptr<SessionControl>{}, std::memory_order_seq_cst);
        return true;
    }

    auto Storage::EraseRetired(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::uint64_t Id, const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (!StateValue || !Entry)
            return;
        try
        {
            auto& Shard = StateValue->Records.ShardFor(Id);
            std::unique_lock Lock(Shard.Gate);
            const auto Found = Shard.Entries.find(Id);
            if (Found == Shard.Entries.end() || Found->second.Entry != Entry ||
                !Entry->Removed.load(std::memory_order_seq_cst))
            {
                return;
            }
            if (Entry->RetirementAcknowledged.load(std::memory_order_acquire))
            {
                Shard.Entries.erase(Found);
            }
        }
        catch (...)
        {
            // 逻辑删除与退休回执已经发布；下次压实可以重试。
        }
    }

    auto Storage::AccountRegistrationDenied(const std::shared_ptr<SessionRegistryState>& StateValue,
        const SessionInfo& Info)
        -> bool
    {
        if (StateValue->ShuttingDown.load(std::memory_order_seq_cst))
        {
            return true;
        }
        if (!Info.AccountId)
        {
            return Info.AccountRuntime.IsValid();
        }
        if (!Info.AccountRuntime.IsValid())
        {
            return true;
        }
        return IsAccountRuntimeDenied(StateValue, Info.AccountId.Value(), Info.AccountRuntime);
    }

    auto Storage::TryCompact(const std::shared_ptr<SessionRegistryState>& StateValue)
        -> void
    {
        CompactRemoved(StateValue);
    }

    auto Storage::ClearRecords(const std::shared_ptr<SessionRegistryState>& StateValue)
        -> void
    {
        for (auto& Shard : StateValue->Records.Shards)
        {
            std::unique_lock Lock(Shard.Gate);
            for (auto& [Id, RecordValue] : Shard.Entries)
            {
                (void)Id;
                RecordValue.Entry->Removed.store(true, std::memory_order_seq_cst);
                if (RecordValue.Entry->CountedActive.exchange(false, std::memory_order_acq_rel))
                {
                    StateValue->ActiveCount.fetch_sub(1U, std::memory_order_release);
                }
                RecordValue.Entry->Control.store(std::shared_ptr<SessionControl>{},
                    std::memory_order_seq_cst);
            }
            Shard.Entries.clear();
        }
    }

    auto Storage::Update(const std::shared_ptr<SessionRegistryState>& StateValue, UpdateRequest Request)
        -> bool
    {
        const auto& Entry = Request.EntryValue;
        const auto Id = Request.Id;
        const auto& Info = Request.Info;
        if (!IsPublished(Entry) || Info.Id != Id || AccountRegistrationDenied(StateValue, Info))
        {
            return false;
        }
        auto& Shard = StateValue->Records.ShardFor(Id);
        {
            std::unique_lock Lock(Shard.Gate);
            const auto It = Shard.Entries.find(Id);
            if (It == Shard.Entries.end() || It->second.Entry != Entry || !IsPublished(Entry))
            {
                return false;
            }
            auto& CurrentInfo = It->second.Info;
            if (CurrentInfo.Generation != Info.Generation || CurrentInfo.Worker != Info.Worker)
            {
                return false;
            }
            CurrentInfo.AccountId = Info.AccountId;
            CurrentInfo.AccountRuntime = Info.AccountRuntime;
            CurrentInfo.identity = Info.identity;
            CurrentInfo.peer = Info.peer;
            CurrentInfo.Target = Info.Target;
            CurrentInfo.Protocol = Info.Protocol;
        }
        if (AccountRegistrationDenied(StateValue, Info))
        {
            RetireRecord(StateValue, Entry);
            return false;
        }
        return true;
    }

    auto Storage::InstallHooks(const std::shared_ptr<SessionRegistryState>& StateValue,
        const std::uint64_t Id, const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!StateValue->OnError && !StateValue->OnMetrics)
        {
            return {};
        }
        const std::weak_ptr<SessionRegistryState> WeakState = StateValue;
        const std::weak_ptr<SessionRegistryEntry> WeakEntry = Entry;
        const auto Control = Entry->Control.load(std::memory_order_acquire);
        if (!Control)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const SessionRegistryHookContext Context{WeakState, WeakEntry, Id};
        if (StateValue->OnError)
        {
            Control->SetErrorHook([Context](Prism::Fault::Failure Failure) { DispatchError(Context, Failure); });
        }
        if (StateValue->OnMetrics)
        {
            Control->SetMetricsHook(
                [Context](const SessionMetrics& Metrics) { DispatchMetrics(Context, Metrics); });
        }
        return {};
    }

    auto Storage::DispatchError(const SessionRegistryHookContext& Context, Prism::Fault::Failure Failure)
        -> void
    {
        const auto Entry = Context.EntryValue.lock();
        if (!IsPublished(Entry))
        {
            return;
        }
        if (const auto StateValue = Context.StateValue.lock(); StateValue && StateValue->OnError)
        {
            StateValue->OnError(Context.Id, Failure);
        }
    }

    auto Storage::DispatchMetrics(const SessionRegistryHookContext& Context, const SessionMetrics& Metrics)
        -> void
    {
        const auto Entry = Context.EntryValue.lock();
        if (!IsPublished(Entry))
        {
            return;
        }
        if (const auto StateValue = Context.StateValue.lock(); StateValue && StateValue->OnMetrics)
        {
            StateValue->OnMetrics(Context.Id, Metrics);
        }
    }

    auto Storage::CompactRemoved(const std::shared_ptr<SessionRegistryState>& StateValue)
        -> void
    {
        for (auto& Shard : StateValue->Records.Shards)
        {
            std::unique_lock Lock(Shard.Gate);
            for (auto It = Shard.Entries.begin(); It != Shard.Entries.end();)
            {
                if (It->second.Entry->Removed.load(std::memory_order_seq_cst) &&
                    It->second.Entry->RetirementAcknowledged.load(std::memory_order_acquire))
                {
                    It = Shard.Entries.erase(It);
                }
                else
                {
                    ++It;
                }
            }
        }
    }

    SessionRegistryEntry::RetirementWaiter::RetirementWaiter(boost::asio::any_io_executor ExecutorValue)
        : Signal(std::move(ExecutorValue), 1U)
    {
    }

    SessionRegistryEntry::SessionRegistryEntry(std::shared_ptr<SessionControl> ControlValue,
        boost::asio::any_io_executor ExecutorValue)
        : Control(std::move(ControlValue)), RetirementExecutor(std::move(ExecutorValue))
    {
    }

    auto Retirement::AwaitRetirement(const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Entry)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        auto Result = RetirementResult(Entry);
        if (Result)
        {
            co_return Result;
        }
        if (Entry->RetirementFailure.Load().Failed())
        {
            co_return Result;
        }

        std::shared_ptr<SessionRegistryEntry::RetirementWaiter> Waiter;
        try
        {
            Waiter = std::make_shared<SessionRegistryEntry::RetirementWaiter>(Entry->RetirementExecutor);
        }
        catch (const std::bad_alloc&)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        Entry->HasRetirementWaiters.store(true, std::memory_order_seq_cst);
        while (!Entry->RetirementAcknowledged.load(std::memory_order_seq_cst))
        {
            auto Current = Entry->RetirementWaiters.load(std::memory_order_acquire);
            Waiter->Next = Current;
            if (Entry->RetirementWaiters.compare_exchange_weak(Current, Waiter, std::memory_order_seq_cst,
                    std::memory_order_acquire))
            {
                break;
            }
        }
        Result = RetirementResult(Entry);
        if (Result || Entry->RetirementFailure.Load().Failed())
        {
            co_return Result;
        }

        boost::system::error_code Error;
        co_await Waiter->Signal.async_receive(boost::asio::redirect_error(boost::asio::use_awaitable, Error));
        if (Error)
        {
            const auto Failure = Entry->RetirementFailure.Load();
            if (Failure.Failed())
            {
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        Result = RetirementResult(Entry);
        co_return Result;
    }

    auto Retirement::PublishRetirementReceipt(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (Entry->RetirementAcknowledged.exchange(true, std::memory_order_seq_cst))
        {
            return;
        }
        if (!Entry->HasRetirementWaiters.load(std::memory_order_seq_cst))
        {
            return;
        }
        auto Waiter = Entry->RetirementWaiters.exchange(
            std::shared_ptr<SessionRegistryEntry::RetirementWaiter>{}, std::memory_order_seq_cst);
        while (Waiter)
        {
            auto Next = std::move(Waiter->Next);
            NotifyWaiter(Entry, Waiter);
            Waiter = std::move(Next);
        }
    }

    auto Retirement::RetirementResult(const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Failure = Entry->RetirementFailure.Load();
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        if (Entry->RetirementAcknowledged.load(std::memory_order_acquire) &&
            Entry->Removed.load(std::memory_order_acquire))
        {
            return {};
        }
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
    }

    auto Retirement::RecordFailure(const std::shared_ptr<SessionRegistryEntry>& Entry,
        Prism::Fault::Failure Failure) noexcept
        -> void
    {
        (void)Entry->RetirementFailure.TrySet(Failure);
    }

    auto Retirement::NotifyWaiter(const std::shared_ptr<SessionRegistryEntry>& Entry,
        const std::shared_ptr<SessionRegistryEntry::RetirementWaiter>& Waiter) noexcept
        -> void
    {
        try
        {
            if (Waiter->Signal.try_send(boost::system::error_code{}))
            {
                return;
            }
            RecordFailure(Entry, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            CloseWaiter(Entry, Waiter);
        }
        catch (const boost::system::system_error& Error)
        {
            RecordFailure(Entry, Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
            CloseWaiter(Entry, Waiter);
        }
        catch (const std::system_error& Error)
        {
            RecordFailure(Entry, Prism::Fault::FromNative(Error.code()));
            CloseWaiter(Entry, Waiter);
        }
        catch (...)
        {
            RecordFailure(Entry, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            CloseWaiter(Entry, Waiter);
        }
    }

    auto Retirement::CloseWaiter(const std::shared_ptr<SessionRegistryEntry>& Entry,
        const std::shared_ptr<SessionRegistryEntry::RetirementWaiter>& Waiter) noexcept
        -> void
    {
        try
        {
            Waiter->Signal.close();
        }
        catch (const boost::system::system_error& Error)
        {
            RecordFailure(Entry, Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            RecordFailure(Entry, Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            RecordFailure(Entry, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
    }

    auto AccountRetire::CancelAndDrain(std::shared_ptr<SessionRegistryState> State,
        const Prism::AccountId Account, const Prism::Account::AccountRuntimeIdentity Runtime)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        if (!Account || !Runtime.IsValid())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Denied = Storage::DenyAccountRuntime(State, Account.Value(), Runtime);
        if (!Denied)
        {
            co_return std::unexpected(Denied.error());
        }

        /** @brief 保存待处理的会话条目、控制对象和退休回执状态。 */
        struct PendingOwner final
        {
            /** @brief 保活待处理的会话注册条目。 */
            std::shared_ptr<SessionRegistryEntry> Entry;
            /** @brief 待取消和排空的共享控制对象；已移除条目可为空。 */
            std::shared_ptr<SessionControl> Control;
            /** @brief 本轮是否需要等待该条目的退休回执。 */
            bool AwaitReceipt{false};
        };

        struct AccountDrainCollector final
        {
            Prism::AccountId Account{};
            Prism::Account::AccountRuntimeIdentity Runtime{};
            std::vector<PendingOwner>& Owners;
            std::optional<Prism::Fault::Failure>& FirstFailure;

            auto Visit(const SessionRegistryRecord& RecordValue) const
                -> void
            {
                if (RecordValue.Info.AccountId != Account || RecordValue.Info.AccountRuntime != Runtime)
                {
                    return;
                }
                auto Control = Storage::GetActiveControl(RecordValue.Entry);
                if (!Control && !Storage::IsPublished(RecordValue.Entry) &&
                    !RecordValue.Entry->Removed.load(std::memory_order_acquire))
                {
                    return;
                }
                const auto Removed = RecordValue.Entry->Removed.load(std::memory_order_acquire);
                if (!Control && !Removed)
                {
                    RecordFirstFailure(FirstFailure, {Prism::Fault::Code::Blocked});
                    return;
                }
                const auto WaitBeforeDrain = !Control && Removed;
                Owners.push_back(PendingOwner{RecordValue.Entry, std::move(Control), WaitBeforeDrain});
            }
        };

        std::vector<PendingOwner> Owners;
        std::optional<Prism::Fault::Failure> FirstFailure;
        const AccountDrainCollector Collector{Account, Runtime, Owners, FirstFailure};
        State->Records.ForEach(
            [&Collector](std::uint64_t, const SessionRegistryRecord& RecordValue)
            { Collector.Visit(RecordValue); });

        for (auto& Owner : Owners)
        {
            if (!Owner.Control)
            {
                continue;
            }
            try
            {
                const auto Cancelled = Owner.Control->Cancel();
                if (!Cancelled)
                    RecordFirstFailure(FirstFailure, Cancelled.error());
            }
            catch (...)
            {
                RecordFirstFailure(FirstFailure, RegistryExceptionFailure(std::current_exception()));
            }
        }
        for (auto& Owner : Owners)
        {
            if (!Owner.Control)
            {
                continue;
            }
            try
            {
                const auto Drained = co_await Owner.Control->Drain();
                Owner.AwaitReceipt = static_cast<bool>(Drained);
                if (!Drained)
                    RecordFirstFailure(FirstFailure, Drained.error());
            }
            catch (...)
            {
                Owner.AwaitReceipt = false;
                RecordFirstFailure(FirstFailure, RegistryExceptionFailure(std::current_exception()));
            }
        }
        for (const auto& Owner : Owners)
        {
            if (!Owner.AwaitReceipt)
            {
                continue;
            }
            const auto Retired = co_await AwaitRetirementSafely(Owner.Entry);
            if (!Retired)
                RecordFirstFailure(FirstFailure, Retired.error());
        }
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto AccountRetire::ReleaseGate(const std::shared_ptr<SessionRegistryState>& State,
        const Prism::AccountId Account, const Prism::Account::AccountRuntimeIdentity Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Storage::RemoveAccountRuntimeDenial(State, Account.Value(), Runtime);
    }

    auto Catalog::Find(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
        -> Prism::Contract::Ingress::StreamCatalogLookup
    {
        using Lookup = Prism::Contract::Ingress::StreamCatalogLookup;
        using Status = Prism::Contract::Ingress::StreamCatalogStatus;
        const auto NotFound = Lookup{Status::NotFound, {}};
        if (!Identity.Session || !Identity.Id)
            return NotFound;
        const auto Found = State_->Records.FindCopy(Identity.Session.Value());
        if (!Found || !Storage::IsPublished(Found->Entry))
            return NotFound;
        const auto& RecordValue = *Found;
        if (RecordValue.Info.Worker != Identity.Worker || RecordValue.Info.Generation != Identity.Generation)
            return NotFound;
        const auto Control = Storage::GetActiveControl(RecordValue.Entry);
        if (!Control)
        {
            auto Result = Status::CapabilityUnavailable;
            if (!Storage::IsPublished(RecordValue.Entry))
                Result = Status::NotFound;
            return {Result, {}};
        }
        const auto Parent = Control->CurrentIdentity();
        if (Parent.SessionId != Identity.Session || Parent.WorkerId != Identity.Worker ||
            Parent.Generation != Identity.Generation)
            return NotFound;
        const auto Snapshot = Control->FindStream(Identity);
        if (!Storage::IsPublished(RecordValue.Entry))
            return NotFound;
        return Snapshot;
    }

    auto Catalog::List(const Prism::Contract::Ingress::StreamListRequest& Request) const
        -> Prism::Contract::Ingress::StreamCatalogPage
    {
        using Status = Prism::Contract::Ingress::StreamCatalogStatus;
        if (!Request.Parent.Session || !Request.Parent.Worker || !Request.Parent.Generation)
        {
            return {Status::NotFound, {}, Request.Cursor, false};
        }
        const auto Found = State_->Records.FindCopy(Request.Parent.Session.Value());
        if (!Found || !Storage::IsPublished(Found->Entry) ||
            Found->Info.Worker != Request.Parent.Worker ||
            Found->Info.Generation != Request.Parent.Generation)
        {
            return {Status::NotFound, {}, Request.Cursor, false};
        }
        const auto Control = Storage::GetActiveControl(Found->Entry);
        if (!Control)
        {
            return {Status::CapabilityUnavailable, {}, Request.Cursor, false};
        }
        auto Result = Control->ListStreams(Request);
        if (!Storage::IsPublished(Found->Entry))
        {
            return {Status::NotFound, {}, Request.Cursor, false};
        }
        return Result;
    }

    auto Catalog::RunReset(std::shared_ptr<State> StateValue,
        Prism::Contract::Ingress::StreamResetRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        using Failure = Prism::Fault::Failure;
        if (!Request.Identity.Session || !Request.Identity.Worker || !Request.Identity.Generation ||
            !Request.Identity.Id || !Request.Task || !Request.ParentTask)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Found = StateValue->Records.FindCopy(Request.Identity.Session.Value());
        if (!Found || !Storage::IsPublished(Found->Entry))
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        const auto& RecordValue = *Found;
        if (RecordValue.Info.Worker != Request.Identity.Worker ||
            RecordValue.Info.Generation != Request.Identity.Generation)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        const auto Control = Storage::GetActiveControl(RecordValue.Entry);
        if (!Control)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto Parent = Control->CurrentIdentity();
        if (Parent.SessionId != Request.Identity.Session || Parent.WorkerId != Request.Identity.Worker ||
            Parent.Generation != Request.Identity.Generation || Parent.TaskId != Request.ParentTask)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        co_return co_await Control->ResetStreamAndDrain(std::move(Request));
    }
} // namespace Prism::Runtime::Detail
