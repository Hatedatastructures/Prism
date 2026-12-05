/** @file SessReg.cpp @brief registry 有界记录快照的 typed 更新入口。 */
#include <Prism/Runtime/Session/SessReg.hpp>
#include <Prism/Runtime/Session/Registry/Detail/AcctRetire.hpp>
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
        try
        {
            std::rethrow_exception(std::move(Error));
        }
        catch (const std::bad_alloc&)
        {
            return {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (const boost::system::system_error& Exception)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code()));
        }
        catch (const std::system_error& Exception)
        {
            return Prism::Fault::FromNative(Exception.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::Blocked};
        }
    }

    auto RecordFirstFailure(std::optional<Prism::Fault::Failure>& First,
                            const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed() && !First)
            First = Failure;
    }

    [[nodiscard]] auto
    AwaitRetirementSafely(const std::shared_ptr<Prism::Runtime::Detail::SessionRegistryEntry>& Entry)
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
    SessReg::Registration::Registration(Registration&& Other) noexcept
        : State_(std::move(Other.State_)), Entry_(std::move(Other.Entry_)), Id_(Other.Id_),
          Active_(Other.Active_)
    {
        Other.Id_ = 0;
        Other.Active_ = false;
    }

    auto SessReg::Registration::operator=(Registration&& Other) noexcept
        -> Registration&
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

    SessReg::Registration::~Registration()
    {
        Reset();
    }

    auto SessReg::Registration::Reset() noexcept
        -> void
    {
        if (!Active_ || !State_)
        {
            return;
        }
        Active_ = false;
        SessReg::Storage::RetireRecord(Entry_);
        Detail::Retirement::AcknowledgeRetirement(Entry_);
        SessReg::Storage::EraseRetired(State_, Id_, Entry_);
        State_.reset();
        Entry_.reset();
        Id_ = 0;
    }

    auto SessReg::Registration::Update(SessInfo Info)
        -> bool
    {
        if (!Active_ || !State_ || Info.Id != Id_)
        {
            return false;
        }
        return SessReg::Update(State_, Storage::UpdateRequest{Entry_, Id_, std::move(Info)});
    }

    SessReg::Registration::Registration(std::shared_ptr<State> StateValue, const std::uint64_t Id,
                                                std::shared_ptr<EntryState> EntryValue) noexcept
        : State_(std::move(StateValue)), Entry_(std::move(EntryValue)), Id_(Id), Active_(true)
    {
    }

    SessReg::SessReg() : State_(std::make_shared<State>()), StreamCatalog_(State_)
    {
    }

    auto SessReg::SetErrorHook(ErrorHook Hook)
        -> void
    {
        State_->OnError = std::move(Hook);
    }

    auto SessReg::SetMetricsHook(MetricsHook Hook)
        -> void
    {
        State_->OnMetrics = std::move(Hook);
    }

    auto SessReg::Update(const std::shared_ptr<State>& StateValue, Storage::UpdateRequest Request)
        -> bool
    {
        return Storage::Update(StateValue, std::move(Request));
    }

    auto SessReg::Register(SessInfo Info, std::shared_ptr<SessCtrl> Control)
        -> Registration
    {
        const auto Id = Info.Id;
        if (!StageRegistration(std::move(Info), std::move(Control)))
            return {};
        return CommitRegistration(Id);
    }

    auto SessReg::StageRegistration(SessInfo Info, std::shared_ptr<SessCtrl> Control)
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
            while (true)
            {
                if (Storage::AccountRegistrationDenied(State_, Info))
                {
                    RollbackRegistration(Entry, false);
                    return false;
                }
                auto Current = State_->Records.load(std::memory_order_seq_cst);
                const auto Existing = Current->Find(Id);
                if (Existing != Current->end())
                {
                    const auto& OldEntry = Existing->second.Entry;
                    const auto SafeToReuse = OldEntry->Removed.load(std::memory_order_seq_cst) &&
                        OldEntry->RetirementAcknowledged.load(std::memory_order_acquire);
                    if (!SafeToReuse)
                        return false;
                }
                auto Next = Storage::CopyMutable(*Current);
                Next->Set(Id, Record{Info, Entry});
                std::shared_ptr<const RecordMap> Published(std::move(Next));
                if (State_->Records.compare_exchange_weak(Current, Published, std::memory_order_seq_cst))
                {
                    if (Storage::AccountRegistrationDenied(State_, Info))
                    {
                        RollbackRegistration(Entry, false);
                        return false;
                    }
                    return true;
                }
            }
        }
        catch (...)
        {
            RollbackRegistration(Entry, false);
            return false;
        }
    }

    auto SessReg::CommitRegistration(const std::uint64_t Id)
        -> Registration
    {
        const auto Current = State_->Records.load(std::memory_order_seq_cst);
        const auto It = Current->Find(Id);
        if (It == Current->end())
            return {};
        const auto Entry = It->second.Entry;
        if (!Entry || Entry->Removed.load(std::memory_order_seq_cst) ||
            Entry->RegistrationPublished.load(std::memory_order_seq_cst))
            return {};

        auto Published = false;
        try
        {
            if (Storage::AccountRegistrationDenied(State_, It->second.Info))
            {
                RollbackRegistration(Entry, false);
                return {};
            }
            const auto Installed = Storage::InstallHooks(State_, Id, Entry);
            if (!Installed || Storage::AccountRegistrationDenied(State_, It->second.Info))
            {
                RollbackRegistration(Entry, false);
                return {};
            }
            auto Expected = false;
            if (!Entry->RegistrationPublished.compare_exchange_strong(Expected, true,
                                                                      std::memory_order_seq_cst))
                return {};
            Published = true;
            if (Storage::AccountRegistrationDenied(State_, It->second.Info) ||
                Entry->Removed.load(std::memory_order_seq_cst))
            {
                RollbackRegistration(Entry, true);
                return {};
            }
            return Registration(State_, Id, Entry);
        }
        catch (...)
        {
            RollbackRegistration(Entry, Published);
            return {};
        }
    }

    auto SessReg::RollbackRegistration(const std::shared_ptr<EntryState>& Entry,
                                               const bool Published) noexcept
        -> void
    {
        if (!Entry)
            return;
        Storage::RetireRecord(Entry);
        if (Published)
            Detail::Retirement::AcknowledgeRetirement(Entry);
        else
            Detail::Retirement::AcknowledgeRejectedRegistration(Entry);
        try
        {
            Storage::TryCompact(State_);
        }
        catch (...)
        {
        }
    }

    auto SessReg::Remove(const std::uint64_t Id)
        -> bool
    {
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Id);
        return It != Current->end() && Storage::IsPublished(It->second.Entry) &&
            Storage::RetireRecord(It->second.Entry);
    }

    auto SessReg::Cancel(const std::uint64_t Id)
        -> bool
    {
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Id);
        if (It == Current->end())
            return false;
        const auto Control = Storage::GetActiveControl(It->second.Entry);
        if (!Control)
            return false;
        return static_cast<bool>(Control->Cancel());
    }

    auto SessReg::CancelAndDrain(const std::uint64_t Id)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Id);
        if (It == Current->end())
            co_return std::expected<void, Prism::Fault::Failure>{};
        const auto Removed = It->second.Entry->Removed.load(std::memory_order_seq_cst);
        const auto Published = It->second.Entry->RegistrationPublished.load(std::memory_order_seq_cst);
        if (!Removed && !Published)
            co_return std::expected<void, Prism::Fault::Failure>{};
        const auto Control = Storage::GetActiveControl(It->second.Entry);
        if (!Control)
        {
            if (Removed)
                co_return co_await AwaitRetirementSafely(It->second.Entry);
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
            const auto Retired = co_await AwaitRetirementSafely(It->second.Entry);
            if (!Retired)
                RecordFirstFailure(FirstFailure, Retired.error());
        }
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto SessReg::CancelAccountAndDrain(const Prism::AccountId Account,
                                                const Prism::Account::AccountRuntimeIdentity Runtime)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Detail::AcctRetire::CancelAndDrain(State_, Account, Runtime);
    }

    auto SessReg::ReleaseAccountRuntimeGate(const Prism::AccountId Account,
                                                    const Prism::Account::AccountRuntimeIdentity Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Detail::AcctRetire::ReleaseGate(State_, Account, Runtime);
    }

    auto SessReg::CancelAll()
        -> std::size_t
    {
        std::size_t Count = 0;
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (const auto Control = Storage::GetActiveControl(RecordValue.Entry))
            {
                if (Control->Cancel())
                    ++Count;
            }
        }
        return Count;
    }

    auto SessReg::BeginShutdown() noexcept
        -> void
    {
        State_->ShuttingDown.store(true, std::memory_order_seq_cst);
    }

    auto SessReg::RequestShutdown() noexcept
        -> void
    {
        BeginShutdown();
        const auto Current = State_->Records.load(std::memory_order_seq_cst);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (const auto Control = Storage::GetActiveControl(RecordValue.Entry))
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
    }

    auto SessReg::Find(const std::uint64_t Id, SessInfo& Out) const
        -> bool
    {
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Id);
        if (It == Current->end() || !Storage::IsPublished(It->second.Entry))
            return false;
        Out = It->second.Info;
        return true;
    }

    auto SessReg::FindStream(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
        -> Prism::Contract::Ingress::StreamCatalogLookup
    {
        return StreamCatalog_.Find(Identity);
    }

    auto SessReg::ListStreams(const Prism::Contract::Ingress::StreamListRequest& Request) const
        -> Prism::Contract::Ingress::StreamCatalogPage
    {
        return StreamCatalog_.List(Request);
    }

    auto SessReg::ResetStreamAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return StreamCatalog_.ResetAndDrain(std::move(Request));
    }

    auto SessReg::Size() const
        -> std::size_t
    {
        std::size_t Count = 0;
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (Storage::IsPublished(RecordValue.Entry))
                ++Count;
        }
        return Count;
    }

    auto SessReg::PendingRemovals() const noexcept
        -> std::size_t
    {
        std::size_t Count = 0;
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (RecordValue.Entry->Removed.load(std::memory_order_seq_cst))
                ++Count;
        }
        return Count;
    }

    auto SessReg::Snapshot() const
        -> std::shared_ptr<const MapT>
    {
        auto Result = std::make_shared<MapT>();
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            if (Storage::IsPublished(RecordValue.Entry))
                Result->emplace(Id, RecordValue.Info);
        }
        return Result;
    }

    auto SessReg::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
            {
                auto Result = co_await Control->Drain();
                if (!Result)
                    co_return Result;
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto SessReg::Shutdown()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        BeginShutdown();
        const auto Current = State_->Records.load(std::memory_order_acquire);
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (auto Control = Storage::GetActiveControl(RecordValue.Entry))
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
    auto RecordMap::Iterator::operator++()
        -> Iterator&
    {
        ++Position_;
        if (Position_ != Owner_->Shards_[Index_]->end())
            return *this;
        do
        {
            ++Index_;
        }
        while (Index_ < ShardCount && (!Owner_->Shards_[Index_] || Owner_->Shards_[Index_]->empty()));
        if (Index_ < ShardCount)
            Position_ = Owner_->Shards_[Index_]->begin();
        return *this;
    }

    auto RecordMap::Iterator::operator==(const Iterator& Other) const
        -> bool
    {
        if (Owner_ != Other.Owner_ || Index_ != Other.Index_)
            return false;
        return Index_ == ShardCount || Position_ == Other.Position_;
    }

    auto RecordMap::begin() const
        -> Iterator
    {
        for (std::size_t Index = 0; Index < ShardCount; ++Index)
            if (Shards_[Index] && !Shards_[Index]->empty())
                return {this, Index, Shards_[Index]->begin()};
        return end();
    }

    auto RecordMap::Find(const std::uint64_t Id) const
        -> Iterator
    {
        const auto ShardIndex = Index(Id);
        const auto& Current = Shards_[ShardIndex];
        if (!Current)
            return end();
        const auto Position = Current->find(Id);
        if (Position == Current->end())
        {
            return end();
        }
        return Iterator{this, ShardIndex, Position};
    }

    auto RecordMap::Empty() const noexcept
        -> bool
    {
        for (const auto& Current : Shards_)
            if (Current && !Current->empty())
                return false;
        return true;
    }

    auto RecordMap::Set(const std::uint64_t Id, SessionRegistryRecord Value)
        -> void
    {
        const auto ShardIndex = Index(Id);
        std::shared_ptr<Shard> Next;
        if (Shards_[ShardIndex])
        {
            Next = std::make_shared<Shard>(*Shards_[ShardIndex]);
        }
        else
        {
            Next = std::make_shared<Shard>();
        }
        Next->insert_or_assign(Id, std::move(Value));
        Shards_[ShardIndex] = std::move(Next);
    }

    auto RecordMap::PruneShard(const std::uint64_t Id)
        -> void
    {
        const auto ShardIndex = Index(Id);
        const auto& Current = Shards_[ShardIndex];
        if (!Current)
            return;
        auto HasRemoved = false;
        for (const auto& [Key, Record] : *Current)
        {
            (void)Key;
            if (Record.Entry->Removed.load(std::memory_order_seq_cst) &&
                Record.Entry->RetirementAcknowledged.load(std::memory_order_acquire))
            {
                HasRemoved = true;
                break;
            }
        }
        if (!HasRemoved)
            return;
        auto Next = std::make_shared<Shard>();
        for (const auto& [Key, Record] : *Current)
            if (!Record.Entry->Removed.load(std::memory_order_seq_cst) ||
                !Record.Entry->RetirementAcknowledged.load(std::memory_order_acquire))
            {
                Next->emplace(Key, Record);
            }
        if (Next->empty())
        {
            Shards_[ShardIndex] = std::shared_ptr<const Shard>{};
        }
        else
        {
            Shards_[ShardIndex] = std::move(Next);
        }
    }

    auto RecordMap::PruneRemoved()
        -> void
    {
        for (std::size_t ShardIndex = 0; ShardIndex < ShardCount; ++ShardIndex)
            PruneShard(static_cast<std::uint64_t>(ShardIndex));
    }

    auto Retirement::AcknowledgeRetirement(
        const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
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

    auto Storage::CopyActive(const RecordMap& Records)
        -> std::shared_ptr<RecordMap>
    {
        auto Result = std::make_shared<RecordMap>(Records);
        Result->PruneRemoved();
        return Result;
    }

    auto Storage::CopyMutable(const RecordMap& Records)
        -> std::shared_ptr<RecordMap>
    {
        return std::make_shared<RecordMap>(Records);
    }

    auto Storage::IsPublished(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> bool
    {
        return Entry && Entry->RegistrationPublished.load(std::memory_order_seq_cst) &&
            !Entry->Removed.load(std::memory_order_seq_cst);
    }

    auto Storage::GetActiveControl(const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> std::shared_ptr<SessCtrl>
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

    auto Storage::IsAccountRuntimeDenied(
        const std::shared_ptr<SessionRegistryState>& StateValue, const std::uint64_t Account,
        const Prism::Account::AccountRuntimeIdentity& Runtime)
        -> bool
    {
        const auto Denied = StateValue->DeniedAccountRuntimes.load(std::memory_order_seq_cst);
        return Denied->contains(AccountRuntimeKey{Account, Runtime});
    }

    auto Storage::DenyAccountRuntime(const std::shared_ptr<SessionRegistryState>& StateValue,
                                                    const std::uint64_t Account,
                                                    const Prism::Account::AccountRuntimeIdentity& Runtime)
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

    auto Storage::RemoveAccountRuntimeDenial(
        const std::shared_ptr<SessionRegistryState>& StateValue, const std::uint64_t Account,
        const Prism::Account::AccountRuntimeIdentity& Runtime)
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

    auto Storage::RetireRecord(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> bool
    {
        if (!Entry || Entry->Removed.exchange(true, std::memory_order_seq_cst))
        {
            return false;
        }
        Entry->Control.store(std::shared_ptr<SessCtrl>{}, std::memory_order_seq_cst);
        return true;
    }

    auto Storage::EraseRetired(const std::shared_ptr<SessionRegistryState>& StateValue,
                                              const std::uint64_t Id,
                                              const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (!StateValue || !Entry)
            return;
        try
        {
            while (true)
            {
                auto Current = StateValue->Records.load(std::memory_order_acquire);
                const auto Found = Current->Find(Id);
                if (Found == Current->end() || Found->second.Entry != Entry ||
                    !Entry->Removed.load(std::memory_order_seq_cst))
                    return;
                if (ConsumeCompactionFailure(StateValue))
                    return;
                auto Next = std::make_shared<RecordMap>(*Current);
                Next->PruneShard(Id);
                std::shared_ptr<const RecordMap> Published(std::move(Next));
                if (StateValue->Records.compare_exchange_weak(Current, Published, std::memory_order_acq_rel,
                                                              std::memory_order_acquire))
                    return;
            }
        }
        catch (...)
        {
            // 逻辑删除与退休回执已经发布；下次压实可以重试。
        }
    }

    auto
    Storage::AccountRegistrationDenied(const std::shared_ptr<SessionRegistryState>& StateValue,
                                                      const SessInfo& Info)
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
        while (true)
        {
            auto Current = StateValue->Records.load(std::memory_order_acquire);
            if (Current->Empty())
            {
                return;
            }
            for (const auto& [Id, RecordValue] : *Current)
            {
                (void)Id;
                RecordValue.Entry->Removed.store(true, std::memory_order_seq_cst);
                RecordValue.Entry->Control.store(std::shared_ptr<SessCtrl>{},
                                                 std::memory_order_seq_cst);
            }
            auto Empty = std::make_shared<const RecordMap>();
            if (StateValue->Records.compare_exchange_weak(Current, Empty, std::memory_order_acq_rel,
                                                          std::memory_order_acquire))
            {
                return;
            }
        }
    }

    auto Storage::Update(const std::shared_ptr<SessionRegistryState>& StateValue,
                                        UpdateRequest Request)
        -> bool
    {
        const auto& Entry = Request.EntryValue;
        const auto Id = Request.Id;
        const auto& Info = Request.Info;
        if (!IsPublished(Entry) || Info.Id != Id)
        {
            return false;
        }
        while (true)
        {
            if (AccountRegistrationDenied(StateValue, Info))
            {
                return false;
            }
            auto Current = StateValue->Records.load(std::memory_order_seq_cst);
            const auto It = Current->Find(Id);
            if (It == Current->end() || It->second.Entry != Entry || !IsPublished(Entry))
            {
                return false;
            }
            if (It->second.Info.Generation != Info.Generation || It->second.Info.Worker != Info.Worker)
            {
                return false;
            }
            auto Next = CopyMutable(*Current);
            const auto NextIt = Next->Find(Id);
            if (NextIt == Next->end())
            {
                return false;
            }
            auto Updated = NextIt->second;
            auto& CurrentInfo = Updated.Info;
            CurrentInfo.AccountId = Info.AccountId;
            CurrentInfo.AccountRuntime = Info.AccountRuntime;
            CurrentInfo.identity = Info.identity;
            CurrentInfo.peer = Info.peer;
            CurrentInfo.Target = Info.Target;
            CurrentInfo.Protocol = Info.Protocol;
            Next->Set(Id, std::move(Updated));
            std::shared_ptr<const RecordMap> Published(std::move(Next));
            if (StateValue->Records.compare_exchange_weak(Current, Published, std::memory_order_seq_cst))
            {
                if (AccountRegistrationDenied(StateValue, Info))
                {
                    RetireRecord(Entry);
                    return false;
                }
                return true;
            }
        }
    }

    auto Storage::InstallHooks(const std::shared_ptr<SessionRegistryState>& StateValue,
                                              const std::uint64_t Id,
                                              const std::shared_ptr<SessionRegistryEntry>& Entry)
        -> std::expected<void, Prism::Fault::Failure>
    {
        const std::weak_ptr<SessionRegistryState> WeakState = StateValue;
        const std::weak_ptr<SessionRegistryEntry> WeakEntry = Entry;
        const auto Control = Entry->Control.load(std::memory_order_seq_cst);
        if (!Control)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const SessionRegistryHookContext Context{WeakState, WeakEntry, Id};
        Control->SetErrorHook([Context](Prism::Fault::Failure Failure) { DispatchError(Context, Failure); });
        auto Failures = StateValue->FailNextMetricsHookInstallation.load(std::memory_order_acquire);
        while (Failures != 0)
        {
            if (StateValue->FailNextMetricsHookInstallation.compare_exchange_weak(
                    Failures, Failures - 1, std::memory_order_acq_rel, std::memory_order_acquire))
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }
        Control->SetMetricsHook([Context](const SessionMetrics& Metrics)
                                { DispatchMetrics(Context, Metrics); });
        return {};
    }

    auto Storage::DispatchError(const SessionRegistryHookContext& Context,
                                               Prism::Fault::Failure Failure)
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

    auto Storage::DispatchMetrics(const SessionRegistryHookContext& Context,
                                                 const SessionMetrics& Metrics)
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

    auto
    Storage::ConsumeCompactionFailure(const std::shared_ptr<SessionRegistryState>& StateValue)
        -> bool
    {
        auto Failures = StateValue->FailNextRemovalCompaction.load(std::memory_order_acquire);
        while (Failures != 0)
        {
            if (StateValue->FailNextRemovalCompaction.compare_exchange_weak(
                    Failures, Failures - 1, std::memory_order_acq_rel, std::memory_order_acquire))
            {
                return true;
            }
        }
        return false;
    }

    auto Storage::CompactRemoved(const std::shared_ptr<SessionRegistryState>& StateValue)
        -> void
    {
        while (true)
        {
            auto Current = StateValue->Records.load(std::memory_order_acquire);
            bool HasRemoved = false;
            for (const auto& [Id, RecordValue] : *Current)
            {
                (void)Id;
                HasRemoved = HasRemoved ||
                    (RecordValue.Entry->Removed.load(std::memory_order_seq_cst) &&
                     RecordValue.Entry->RetirementAcknowledged.load(std::memory_order_acquire));
            }
            if (!HasRemoved)
            {
                return;
            }
            if (ConsumeCompactionFailure(StateValue))
                return;
            auto Next = CopyActive(*Current);
            std::shared_ptr<const RecordMap> Published(std::move(Next));
            if (StateValue->Records.compare_exchange_weak(Current, Published, std::memory_order_acq_rel,
                                                          std::memory_order_acquire))
            {
                continue;
            }
        }
    }

    SessionRegistryEntry::RetirementWaiter::RetirementWaiter(boost::asio::any_io_executor ExecutorValue)
        : Signal(std::move(ExecutorValue), 1U)
    {
    }

    SessionRegistryEntry::SessionRegistryEntry(std::shared_ptr<SessCtrl> ControlValue,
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

        while (!Entry->RetirementAcknowledged.load(std::memory_order_acquire))
        {
            auto Current = Entry->RetirementWaiters.load(std::memory_order_acquire);
            Waiter->Next = Current;
            if (Entry->RetirementWaiters.compare_exchange_weak(Current, Waiter, std::memory_order_acq_rel,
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

    auto Retirement::PublishRetirementReceipt(
        const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
        -> void
    {
        if (Entry->RetirementAcknowledged.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        auto Waiter = Entry->RetirementWaiters.exchange(
            std::shared_ptr<SessionRegistryEntry::RetirementWaiter>{}, std::memory_order_acq_rel);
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

    auto Retirement::NotifyWaiter(
        const std::shared_ptr<SessionRegistryEntry>& Entry,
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

    auto Retirement::CloseWaiter(
        const std::shared_ptr<SessionRegistryEntry>& Entry,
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

    auto
    AcctRetire::CancelAndDrain(std::shared_ptr<SessionRegistryState> State,
                                                     const Prism::AccountId Account,
                                                     const Prism::Account::AccountRuntimeIdentity Runtime)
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

        const auto Current = State->Records.load(std::memory_order_seq_cst);

        /** @brief 保存待处理的会话条目、控制对象和退休回执状态。 */
        struct PendingOwner final
        {
            /** @brief 保活待处理的会话注册条目。 */
            std::shared_ptr<SessionRegistryEntry> Entry;
            /** @brief 待取消和排空的共享控制对象；已移除条目可为空。 */
            std::shared_ptr<SessCtrl> Control;
            /** @brief 本轮是否需要等待该条目的退休回执。 */
            bool AwaitReceipt{false};
        };

        std::vector<PendingOwner> Owners;
        std::optional<Prism::Fault::Failure> FirstFailure;
        for (const auto& [Id, RecordValue] : *Current)
        {
            (void)Id;
            if (RecordValue.Info.AccountId != Account || RecordValue.Info.AccountRuntime != Runtime)
            {
                continue;
            }
            auto Control = Storage::GetActiveControl(RecordValue.Entry);
            if (!Control && !Storage::IsPublished(RecordValue.Entry) &&
                !RecordValue.Entry->Removed.load(std::memory_order_acquire))
            {
                continue;
            }
            const auto Removed = RecordValue.Entry->Removed.load(std::memory_order_acquire);
            if (!Control && !Removed)
            {
                RecordFirstFailure(FirstFailure, {Prism::Fault::Code::Blocked});
                continue;
            }
            const auto WaitBeforeDrain = !Control && Removed;
            Owners.push_back(PendingOwner{RecordValue.Entry, std::move(Control), WaitBeforeDrain});
        }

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

    auto AcctRetire::ReleaseGate(const std::shared_ptr<SessionRegistryState>& State,
                                                       const Prism::AccountId Account,
                                                       const Prism::Account::AccountRuntimeIdentity Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Storage::RemoveAccountRuntimeDenial(State, Account.Value(), Runtime);
    }

    auto Catalog::Find(const Prism::Contract::Ingress::StreamIdentity& Identity)
        const noexcept
        -> Prism::Contract::Ingress::StreamCatalogLookup
    {
        using Lookup = Prism::Contract::Ingress::StreamCatalogLookup;
        using Status = Prism::Contract::Ingress::StreamCatalogStatus;
        const auto NotFound = Lookup{Status::NotFound, {}};
        if (!Identity.Session || !Identity.Id)
            return NotFound;
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Identity.Session.Value());
        if (It == Current->end() || !Storage::IsPublished(It->second.Entry))
            return NotFound;
        const auto& RecordValue = It->second;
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
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Request.Parent.Session.Value());
        if (It == Current->end() || !Storage::IsPublished(It->second.Entry) ||
            It->second.Info.Worker != Request.Parent.Worker ||
            It->second.Info.Generation != Request.Parent.Generation)
        {
            return {Status::NotFound, {}, Request.Cursor, false};
        }
        const auto Control = Storage::GetActiveControl(It->second.Entry);
        if (!Control)
        {
            return {Status::CapabilityUnavailable, {}, Request.Cursor, false};
        }
        auto Result = Control->ListStreams(Request);
        if (!Storage::IsPublished(It->second.Entry))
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
        const auto Current = StateValue->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Request.Identity.Session.Value());
        if (It == Current->end() || !Storage::IsPublished(It->second.Entry))
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        const auto& RecordValue = It->second;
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
