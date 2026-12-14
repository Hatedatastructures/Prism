/** @file Cache.cpp @brief DNS 结果缓存与 LRU 实现。 */
#include <Prism/Network/Dns/Cache.hpp>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <iterator>
#include <utility>

namespace Prism::Network::Dns
{
    Cache::Cache(const CacheOptions Options) : Options_(Options), Unlimited_(Options.MaxEntries == 0)
    {
    }

    auto Cache::Get(const std::string& Domain, const std::uint16_t QTypeValue)
        -> std::optional<IpList>
    {
        const auto It = Index_.find(CacheKeyView{Domain, QTypeValue});
        if (It == Index_.end())
        {
            return std::nullopt;
        }
        Entry& EntryValue = Slots_[It->second];
        if (std::chrono::steady_clock::now() >= EntryValue.Expire)
        {
            if (Options_.Policy == StalePolicy::Discard)
            {
                Drop(It);
                return std::nullopt;
            }
            Promote(It->second);
            if (EntryValue.Failed)
            {
                return IpList{};
            }
            return EntryValue.Ips;
        }
        Promote(It->second);
        if (EntryValue.Failed)
        {
            return IpList{};
        }
        return EntryValue.Ips;
    }

    auto Cache::Peek(const std::string_view Domain, const std::uint16_t QTypeValue) const
        -> std::optional<IpList>
    {
        const auto It = Index_.find(CacheKeyView{Domain, QTypeValue});
        if (It == Index_.end())
        {
            return std::nullopt;
        }
        const Entry& EntryValue = Slots_[It->second];
        if (std::chrono::steady_clock::now() >= EntryValue.Expire && Options_.Policy == StalePolicy::Discard)
        {
            return std::nullopt;
        }
        if (EntryValue.Failed)
        {
            return IpList{};
        }
        return EntryValue.Ips;
    }

    auto Cache::Touch(const std::string_view Domain, const std::uint16_t QTypeValue) noexcept
        -> void
    {
        const auto It = Index_.find(CacheKeyView{Domain, QTypeValue});
        if (It == Index_.end())
        {
            return;
        }
        const Entry& EntryValue = Slots_[It->second];
        if (std::chrono::steady_clock::now() >= EntryValue.Expire && Options_.Policy == StalePolicy::Discard)
        {
            return;
        }
        Promote(It->second);
    }

    auto Cache::Put(const PutInput& Input)
        -> void
    {
        auto Ttl = Input.Ttl;
        if (Options_.TtlMax > std::chrono::seconds{0})
        {
            Ttl = std::min(Ttl, Options_.TtlMax);
        }
        Ttl = std::max(Ttl, Options_.TtlMin);
        if (!Input.Failed && Ttl <= std::chrono::seconds::zero())
        {
            return;
        }
        Store(Input, Ttl);
    }

    auto Cache::PutNegative(const std::string& Domain, const std::uint16_t QTypeValue)
        -> void
    {
        if (Options_.NegativeTtl <= std::chrono::seconds::zero())
        {
            return;
        }
        PutInput Input;
        Input.Domain = Domain;
        Input.QType = QTypeValue;
        Input.Ttl = Options_.NegativeTtl;
        Input.Failed = true;
        Store(Input, Options_.NegativeTtl);
    }

    auto Cache::EvictExpired()
        -> std::size_t
    {
        const auto Now = std::chrono::steady_clock::now();
        std::size_t Evicted = 0;
        for (auto It = Index_.begin(); It != Index_.end();)
        {
            auto Current = It++;
            const Entry& EntryValue = Slots_[Current->second];
            if (Now >= EntryValue.Expire)
            {
                Drop(Current);
                ++Evicted;
            }
        }
        if (Index_.empty() && !Slots_.empty())
        {
            Clear();
        }
        return Evicted;
    }

    auto Cache::Size() const
        -> std::size_t
    {
        return Index_.size();
    }

    auto Cache::Clear()
        -> void
    {
        Index{}.swap(Index_);
        Oldest_ = NoSlot;
        Newest_ = NoSlot;
        std::vector<std::size_t>{}.swap(Free_);
        std::vector<Entry>{}.swap(Slots_);
        LiveCount_ = 0;
    }

    auto Cache::MakeKey(const std::string& Domain, const std::uint16_t QTypeValue)
        -> std::string
    {
        return Domain + ':' + std::to_string(QTypeValue);
    }

    auto Cache::Unlink(const std::size_t Slot) noexcept
        -> void
    {
        auto& EntryValue = Slots_[Slot];
        if (!EntryValue.Linked)
        {
            return;
        }
        if (EntryValue.Previous == NoSlot)
        {
            Oldest_ = EntryValue.Next;
        }
        else
        {
            Slots_[EntryValue.Previous].Next = EntryValue.Next;
        }
        if (EntryValue.Next == NoSlot)
        {
            Newest_ = EntryValue.Previous;
        }
        else
        {
            Slots_[EntryValue.Next].Previous = EntryValue.Previous;
        }
        EntryValue.Previous = NoSlot;
        EntryValue.Next = NoSlot;
        EntryValue.Linked = false;
    }

    auto Cache::Promote(const std::size_t Slot) noexcept
        -> void
    {
        if (Slot == Newest_)
        {
            return;
        }
        Unlink(Slot);
        auto& EntryValue = Slots_[Slot];
        EntryValue.Previous = Newest_;
        EntryValue.Next = NoSlot;
        EntryValue.Linked = true;
        if (Newest_ == NoSlot)
        {
            Oldest_ = Slot;
        }
        else
        {
            Slots_[Newest_].Next = Slot;
        }
        Newest_ = Slot;
    }

    auto Cache::EvictOldest()
        -> void
    {
        if (Oldest_ == NoSlot)
        {
            return;
        }
        const auto& Oldest = Slots_[Oldest_];
        const auto Found = Index_.find(CacheKeyView{Oldest.Domain, Oldest.QType});
        if (Found != Index_.end())
        {
            Drop(Found);
        }
    }

    auto Cache::Drop(const Index::iterator EntryValue)
        -> void
    {
        const auto Slot = EntryValue->second;
        Unlink(Slot);
        Index_.erase(EntryValue);
        Slots_[Slot].Dead = true;
        --LiveCount_;
        Free_.push_back(Slot);
    }

    auto Cache::Store(const PutInput& Input, const std::chrono::seconds Ttl)
        -> void
    {
        const auto Now = std::chrono::steady_clock::now();
        if (const auto It = Index_.find(CacheKeyView{Input.Domain, Input.QType}); It != Index_.end())
        {
            Drop(It);
        }
        if (!Unlimited_ && LiveCount_ >= Options_.MaxEntries)
        {
            EvictOldest();
        }

        std::size_t Slot;
        if (!Free_.empty())
        {
            Slot = Free_.back();
            Free_.pop_back();
        }
        else
        {
            Slot = Slots_.size();
            Slots_.resize(Slot + 1);
        }

        Entry Fresh;
        Fresh.Domain = Input.Domain;
        Fresh.QType = Input.QType;
        Fresh.Ips = Input.Ips;
        Fresh.Expire = Now + Ttl;
        Fresh.Inserted = Now;
        Fresh.Failed = Input.Failed;
        Fresh.Dead = false;
        Slots_[Slot] = std::move(Fresh);
        Index_.emplace(CacheKey{Input.Domain, Input.QType}, Slot);
        ++LiveCount_;
        Promote(Slot);
    }
} // namespace Prism::Network::Dns
