/**
 * @file IngressGuard.cpp
 * @brief 按源 IP 前缀分片的限流、并发与封禁守卫实现。
 */
#include <Prism/Infra/Support/IngressGuard.hpp>

#include <algorithm>
#include <cstring>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <unordered_map>

namespace Prism::Foundation
{
    namespace
    {
        constexpr std::size_t ShardCount{64U};
        constexpr std::uint64_t TokenScale{1000000ULL};
        constexpr std::uint32_t MaxConfiguredRate{10000000U};

        struct AddressKeyHash final
        {
            [[nodiscard]] auto operator()(const IngressAddressKey& Key) const noexcept
                -> std::size_t
            {
                std::uint64_t Hash = 14695981039346656037ULL;
                std::size_t Length = 4U;
                if (Key.IsV6)
                {
                    Length = 8U;
                }
                Hash ^= static_cast<std::uint64_t>(Key.IsV6);
                Hash *= 1099511628211ULL;
                for (std::size_t Index = 0; Index < Length; ++Index)
                {
                    Hash ^= Key.Bytes[Index];
                    Hash *= 1099511628211ULL;
                }
                return static_cast<std::size_t>(Hash);
            }
        };

        using AddressList = std::list<IngressAddressKey>;
        using BanExpiryMap = std::multimap<std::chrono::steady_clock::time_point, IngressAddressKey>;

        struct ClientRecord final
        {
            std::size_t ActiveConnections{0};
            std::uint64_t Tokens{0};
            std::chrono::steady_clock::time_point LastRefill{};
            std::chrono::steady_clock::time_point LastSeen{};
            std::chrono::steady_clock::time_point BannedUntil{};
            std::uint32_t ConsecutiveFailures{0};
            bool InBannedMap{false};
            AddressList::iterator ListIt{};
            BanExpiryMap::iterator BanIt{};
        };

        struct alignas(64) ShardState final
        {
            std::mutex Mutex;
            std::unordered_map<IngressAddressKey, ClientRecord, AddressKeyHash> Entries;
            AddressList IdleList;
            AddressList ActiveList;
            AddressList HeldList;
            BanExpiryMap BannedByExpiry;
        };

        [[nodiscard]] auto EffectiveRate(const IngressGuardConfig& Config) noexcept
            -> std::uint64_t
        {
            return std::min(Config.RatePerSecondPerIp, MaxConfiguredRate);
        }

        [[nodiscard]] auto EffectiveBurst(const IngressGuardConfig& Config) noexcept
            -> std::uint64_t
        {
            const auto Rate = EffectiveRate(Config);
            if (Rate == 0U)
            {
                return 0U;
            }
            if (Config.BurstPerIp == 0U)
            {
                return Rate;
            }
            return std::min(Config.BurstPerIp, MaxConfiguredRate);
        }

        auto ClearExpiredBan(ShardState& Shard, ClientRecord& Entry,
            const std::chrono::steady_clock::time_point Now) noexcept
            -> void
        {
            if (!Entry.InBannedMap || Now < Entry.BannedUntil)
            {
                return;
            }
            Shard.BannedByExpiry.erase(Entry.BanIt);
            Entry.InBannedMap = false;
            Entry.BanIt = Shard.BannedByExpiry.end();
            Entry.BannedUntil = {};
            if (Entry.ActiveConnections == 0U)
            {
                Shard.IdleList.splice(Shard.IdleList.end(), Shard.HeldList, Entry.ListIt);
            }
        }

        auto PromoteExpiredBans(ShardState& Shard, const IngressGuardConfig& Config,
            const std::chrono::steady_clock::time_point Now) noexcept
            -> void
        {
            constexpr std::size_t MaxPromotionsPerCall{32U};
            std::size_t Promoted = 0U;
            while (Promoted < MaxPromotionsPerCall && !Shard.BannedByExpiry.empty())
            {
                const auto Front = Shard.BannedByExpiry.begin();
                if (Front->first > Now)
                {
                    break;
                }
                ++Promoted;
                const auto EntryIt = Shard.Entries.find(Front->second);
                Shard.BannedByExpiry.erase(Front);
                if (EntryIt == Shard.Entries.end())
                {
                    continue;
                }
                auto& Record = EntryIt->second;
                Record.InBannedMap = false;
                Record.BanIt = Shard.BannedByExpiry.end();
                Record.BannedUntil = {};
                if (Record.ActiveConnections == 0U)
                {
                    if ((Now - Record.LastSeen) >= Config.IdleEntryTtl)
                    {
                        Shard.HeldList.erase(Record.ListIt);
                        Shard.Entries.erase(EntryIt);
                    }
                    else
                    {
                        Shard.IdleList.splice(Shard.IdleList.end(), Shard.HeldList, Record.ListIt);
                    }
                }
            }
        }

        auto TouchIdleOrder(ShardState& Shard, ClientRecord& Entry) noexcept
            -> void
        {
            if (Entry.ActiveConnections == 0U && !Entry.InBannedMap)
            {
                Shard.IdleList.splice(Shard.IdleList.end(), Shard.IdleList, Entry.ListIt);
            }
        }

        auto RefillTokens(ClientRecord& Entry, const IngressGuardConfig& Config,
            const std::chrono::steady_clock::time_point Now) noexcept
            -> void
        {
            const auto Rate = EffectiveRate(Config);
            if (Rate == 0U)
            {
                return;
            }
            const auto MaxTokens = EffectiveBurst(Config) * TokenScale;
            if (Now <= Entry.LastRefill)
            {
                return;
            }
            const auto ElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(Now - Entry.LastRefill);
            const auto BoundedUs = std::min<std::int64_t>(ElapsedUs.count(), 3600000000LL);
            const std::uint64_t Added = static_cast<std::uint64_t>(std::max<std::int64_t>(0, BoundedUs)) * Rate;
            if (Entry.Tokens >= MaxTokens || Added >= MaxTokens - Entry.Tokens)
            {
                Entry.Tokens = MaxTokens;
            }
            else
            {
                Entry.Tokens += Added;
            }
            Entry.LastRefill = Now;
        }

        auto EvictIdleOrOldest(ShardState& Shard, const IngressGuardConfig& Config,
            const std::chrono::steady_clock::time_point Now) noexcept
            -> bool
        {
            const auto MaxPerShard = std::max<std::size_t>(1U, Config.MaxTrackedIps / ShardCount);
            PromoteExpiredBans(Shard, Config, Now);
            constexpr std::size_t ExtraIdleRetirementBudget{4U};
            std::size_t ExtraRetired = 0U;
            while (!Shard.IdleList.empty())
            {
                const auto& FrontKey = Shard.IdleList.front();
                const auto EntryIt = Shard.Entries.find(FrontKey);
                if (EntryIt == Shard.Entries.end())
                {
                    Shard.IdleList.pop_front();
                    continue;
                }
                const bool MustEvictForCapacity = Shard.Entries.size() >= MaxPerShard;
                const bool IdleExpired = (Now - EntryIt->second.LastSeen) >= Config.IdleEntryTtl;
                if (!MustEvictForCapacity && (!IdleExpired || ExtraRetired >= ExtraIdleRetirementBudget))
                {
                    break;
                }
                if (!MustEvictForCapacity)
                {
                    ++ExtraRetired;
                }
                Shard.IdleList.pop_front();
                Shard.Entries.erase(EntryIt);
            }
            return Shard.Entries.size() < MaxPerShard;
        }

        /** @brief 插入新客户端记录所需的地址、配置与当前时刻。 */
        struct ClientRecordSeed final
        {
            const IngressAddressKey& Key;
            const IngressGuardConfig& Config;
            std::chrono::steady_clock::time_point Now;
        };

        auto InsertClientRecord(ShardState& Shard, const ClientRecordSeed& Seed)
            -> std::unordered_map<IngressAddressKey, ClientRecord, AddressKeyHash>::iterator
        {
            Shard.IdleList.push_back(Seed.Key);
            auto ListIt = std::prev(Shard.IdleList.end());
            try
            {
                ClientRecord Initial;
                Initial.Tokens = EffectiveBurst(Seed.Config) * TokenScale;
                Initial.LastRefill = Seed.Now;
                Initial.LastSeen = Seed.Now;
                Initial.ListIt = ListIt;
                Initial.BanIt = Shard.BannedByExpiry.end();
                return Shard.Entries.emplace(Seed.Key, Initial).first;
            }
            catch (...)
            {
                Shard.IdleList.erase(ListIt);
                throw;
            }
        }
    } // namespace

    auto IngressGuardConfig::Enabled() const noexcept
        -> bool
    {
        return MaxConcurrentPerIp > 0U || RatePerSecondPerIp > 0U || AuthFailureThreshold > 0U;
    }

    IngressLease::IngressLease(std::shared_ptr<IngressGuard> Guard, const IngressAddressKey& Key) noexcept
        : Guard_(std::move(Guard)), Key_(Key), Active_(static_cast<bool>(Guard_))
    {
    }

    IngressLease::~IngressLease() noexcept
    {
        Release();
    }

    IngressLease::IngressLease(IngressLease&& Other) noexcept
        : Guard_(std::move(Other.Guard_)), Key_(Other.Key_), Active_(Other.Active_)
    {
        Other.Active_ = false;
    }

    auto IngressLease::operator=(IngressLease&& Other) noexcept
        -> IngressLease&
    {
        if (this == &Other)
        {
            return *this;
        }
        Release();
        Guard_ = std::move(Other.Guard_);
        Key_ = Other.Key_;
        Active_ = Other.Active_;
        Other.Active_ = false;
        return *this;
    }

    auto IngressLease::Release() noexcept
        -> void
    {
        if (!Active_)
        {
            return;
        }
        Active_ = false;
        if (Guard_)
        {
            Guard_->ReleaseConcurrency(Key_);
            Guard_.reset();
        }
    }

    auto IngressLease::Active() const noexcept
        -> bool
    {
        return Active_;
    }

    struct IngressGuard::State final
    {
        explicit State(const IngressGuardConfig& Value) : Config(Value)
        {
        }

        [[nodiscard]] auto ShardFor(const IngressAddressKey& Key) noexcept
            -> ShardState&
        {
            const std::size_t Hash = AddressKeyHash{}(Key);
            return Shards[Hash & (ShardCount - 1U)];
        }

        IngressGuardConfig Config;
        std::array<ShardState, ShardCount> Shards;
    };

    IngressGuard::IngressGuard(const IngressGuardConfig Config) : State_(std::make_unique<State>(Config))
    {
    }

    IngressGuard::~IngressGuard() = default;

    auto IngressGuard::Create(const IngressGuardConfig Config)
        -> std::shared_ptr<IngressGuard>
    {
        return std::make_shared<IngressGuard>(Config);
    }

    auto IngressGuard::NormalizeAddress(const boost::asio::ip::address& Address) noexcept
        -> IngressAddressKey
    {
        IngressAddressKey Result;
        const auto StoreIpv4 = [&Result](const boost::asio::ip::address_v4& V4) noexcept -> void
        {
            auto Bytes = V4.to_bytes();
            if (Bytes[0] == 127U)
            {
                Bytes = {127U, 0U, 0U, 1U};
            }
            std::memcpy(Result.Bytes.data(), Bytes.data(), Bytes.size());
        };
        if (Address.is_v6())
        {
            const auto V6 = Address.to_v6();
            if (V6.is_v4_mapped())
            {
                StoreIpv4(boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, V6));
                return Result;
            }
            const auto Bytes = V6.to_bytes();
            Result.IsV6 = true;
            std::memcpy(Result.Bytes.data(), Bytes.data(), 8U);
            return Result;
        }
        if (Address.is_v4())
        {
            StoreIpv4(Address.to_v4());
        }
        return Result;
    }

    auto IngressGuard::IsEnabled() const noexcept
        -> bool
    {
        return State_ && State_->Config.Enabled();
    }

    auto IngressGuard::TryAdmit(const boost::asio::ip::address& Address)
        -> std::expected<IngressLease, Prism::Fault::Code>
    {
        return TryAdmitAt(Address, std::chrono::steady_clock::now());
    }

    auto IngressGuard::TryAdmitAt(const boost::asio::ip::address& Address,
        const std::chrono::steady_clock::time_point Now)
        -> std::expected<IngressLease, Prism::Fault::Code>
    {
        if (!IsEnabled())
        {
            return IngressLease{};
        }
        const auto Key = NormalizeAddress(Address);
        auto& Shard = State_->ShardFor(Key);
        std::lock_guard Lock(Shard.Mutex);

        auto It = Shard.Entries.find(Key);
        if (It == Shard.Entries.end())
        {
            if (!EvictIdleOrOldest(Shard, State_->Config, Now))
            {
                return std::unexpected(Prism::Fault::Code::ResourceUnavailable);
            }
            It = InsertClientRecord(Shard, ClientRecordSeed{Key, State_->Config, Now});
        }

        auto& Entry = It->second;
        Entry.LastSeen = Now;
        ClearExpiredBan(Shard, Entry, Now);
        TouchIdleOrder(Shard, Entry);
        if (Now < Entry.BannedUntil)
        {
            return std::unexpected(Prism::Fault::Code::Forbidden);
        }
        if (State_->Config.MaxConcurrentPerIp > 0U &&
            Entry.ActiveConnections >= State_->Config.MaxConcurrentPerIp)
        {
            return std::unexpected(Prism::Fault::Code::ResourceUnavailable);
        }
        if (State_->Config.RatePerSecondPerIp > 0U)
        {
            RefillTokens(Entry, State_->Config, Now);
            if (Entry.Tokens < TokenScale)
            {
                return std::unexpected(Prism::Fault::Code::ResourceUnavailable);
            }
            Entry.Tokens -= TokenScale;
        }
        if (State_->Config.MaxConcurrentPerIp == 0U)
        {
            return IngressLease{};
        }
        const auto Owner = weak_from_this().lock();
        if (!Owner)
        {
            return IngressLease{};
        }
        ++Entry.ActiveConnections;
        if (Entry.ActiveConnections == 1U)
        {
            Shard.ActiveList.splice(Shard.ActiveList.end(), Shard.IdleList, Entry.ListIt);
        }
        return IngressLease(Owner, Key);
    }

    auto IngressGuard::RecordFailure(const boost::asio::ip::address& Address)
        -> bool
    {
        return RecordFailureAt(Address, std::chrono::steady_clock::now());
    }

    auto IngressGuard::RecordFailureAt(const boost::asio::ip::address& Address,
        const std::chrono::steady_clock::time_point Now)
        -> bool
    {
        if (!State_ || State_->Config.AuthFailureThreshold == 0U)
        {
            return false;
        }
        const auto Key = NormalizeAddress(Address);
        auto& Shard = State_->ShardFor(Key);
        std::lock_guard Lock(Shard.Mutex);

        auto It = Shard.Entries.find(Key);
        if (It == Shard.Entries.end())
        {
            if (!EvictIdleOrOldest(Shard, State_->Config, Now))
            {
                return false;
            }
            It = InsertClientRecord(Shard, ClientRecordSeed{Key, State_->Config, Now});
        }
        auto& Entry = It->second;
        Entry.LastSeen = Now;
        ClearExpiredBan(Shard, Entry, Now);
        TouchIdleOrder(Shard, Entry);
        if (Now < Entry.BannedUntil)
        {
            return true;
        }
        ++Entry.ConsecutiveFailures;
        if (Entry.ConsecutiveFailures >= State_->Config.AuthFailureThreshold)
        {
            Entry.ConsecutiveFailures = 0U;
            Entry.BannedUntil = Now + State_->Config.AuthBanDuration;
            Entry.BanIt = Shard.BannedByExpiry.emplace(Entry.BannedUntil, Key);
            Entry.InBannedMap = true;
            if (Entry.ActiveConnections == 0U)
            {
                Shard.HeldList.splice(Shard.HeldList.end(), Shard.IdleList, Entry.ListIt);
            }
            return true;
        }
        return false;
    }

    auto IngressGuard::RecordSuccess(const boost::asio::ip::address& Address)
        -> void
    {
        if (!State_ || State_->Config.AuthFailureThreshold == 0U)
        {
            return;
        }
        const auto Key = NormalizeAddress(Address);
        auto& Shard = State_->ShardFor(Key);
        std::lock_guard Lock(Shard.Mutex);
        const auto It = Shard.Entries.find(Key);
        if (It != Shard.Entries.end())
        {
            It->second.ConsecutiveFailures = 0U;
            if (It->second.InBannedMap)
            {
                Shard.BannedByExpiry.erase(It->second.BanIt);
                It->second.InBannedMap = false;
                It->second.BanIt = Shard.BannedByExpiry.end();
                It->second.BannedUntil = {};
                if (It->second.ActiveConnections == 0U)
                {
                    Shard.IdleList.splice(Shard.IdleList.end(), Shard.HeldList, It->second.ListIt);
                }
            }
        }
    }

    auto IngressGuard::RecordAuthentication(const boost::asio::ip::address& Address,
        const Prism::Fault::Code Result)
        -> bool
    {
        using Prism::Fault::Code;
        switch (Result)
        {
            case Code::Success:
                RecordSuccess(Address);
                return false;
            case Code::AuthFailed:
            case Code::Unauth:
            case Code::Socks5Authfail:
                return RecordFailure(Address);
            default:
                return false;
        }
    }

    auto IngressGuard::IsBanned(const boost::asio::ip::address& Address) const
        -> bool
    {
        return IsBannedAt(Address, std::chrono::steady_clock::now());
    }

    auto IngressGuard::IsBannedAt(const boost::asio::ip::address& Address,
        const std::chrono::steady_clock::time_point Now) const
        -> bool
    {
        if (!State_ || State_->Config.AuthFailureThreshold == 0U)
        {
            return false;
        }
        const auto Key = NormalizeAddress(Address);
        auto& Shard = State_->ShardFor(Key);
        std::lock_guard Lock(Shard.Mutex);
        const auto It = Shard.Entries.find(Key);
        if (It == Shard.Entries.end())
        {
            return false;
        }
        return Now < It->second.BannedUntil;
    }

    auto IngressGuard::ReleaseConcurrency(const IngressAddressKey& Key) noexcept
        -> void
    {
        if (!State_)
        {
            return;
        }
        auto& Shard = State_->ShardFor(Key);
        std::lock_guard Lock(Shard.Mutex);
        const auto It = Shard.Entries.find(Key);
        if (It == Shard.Entries.end())
        {
            return;
        }
        auto& Record = It->second;
        if (Record.ActiveConnections > 0U)
        {
            --Record.ActiveConnections;
            if (Record.ActiveConnections == 0U)
            {
                if (Record.InBannedMap)
                {
                    Shard.HeldList.splice(Shard.HeldList.end(), Shard.ActiveList, Record.ListIt);
                }
                else
                {
                    Shard.IdleList.splice(Shard.IdleList.end(), Shard.ActiveList, Record.ListIt);
                }
            }
        }
    }
} // namespace Prism::Foundation
