/**
 * @file SessionStore.cpp
 * @brief 管理 API 会话管理与防暴力破解状态机实现。
 */

#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Infra/Crypto/Random.hpp>
#include <Prism/Infra/Text/Hex.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/crypto.h>
#include <openssl/mem.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Operations
{

    namespace
    {

        /** @brief 源地址退避表允许追踪的最大独立前缀数量。 */
        constexpr std::size_t MaxTrackedPeers = 4096U;
        /** @brief 源地址封禁指数递增的最大时长上限（24 小时）。 */
        constexpr std::uint64_t MaxBanEscalationSeconds = 86400ULL;
        /** @brief 触发硬封禁前单次失败的渐进退避上限秒数。 */
        constexpr std::uint64_t MaxSoftBackoffSeconds = 30ULL;
        /** @brief 会话令牌原始随机字节长度（256 位）。 */
        constexpr std::size_t SessionTokenBytes = 32U;
        /** @brief 非秘密会话标识随机字节长度（128 位）。 */
        constexpr std::size_t SessionIdBytes = 16U;

        /** @brief 作用域结束时以恒定时间擦除栈上定长字符数组。 */
        template <std::size_t Size>
        struct ScopedCharArrayWiper final
        {
            /** @brief 绑定待擦除的栈上定长字符数组。 */
            explicit ScopedCharArrayWiper(std::array<char, Size>& TargetValue) noexcept
                : Target(TargetValue)
            {
            }

            /** @brief 离开作用域时安全清零目标缓冲区。 */
            ~ScopedCharArrayWiper() noexcept
            {
                OPENSSL_cleanse(Target.data(), Target.size());
            }

            ScopedCharArrayWiper(const ScopedCharArrayWiper&) = delete;
            auto operator=(const ScopedCharArrayWiper&)
                -> ScopedCharArrayWiper& = delete;

            /** @brief 待擦除的栈上字符数组引用。 */
            std::array<char, Size>& Target;
        };

        /** @brief RAII 守卫单个 KDF 并发执行槽位。 */
        class KdfSlotGuard final
        {
        public:
            /** @brief 尝试独占 KDF 执行槽位。 */
            explicit KdfSlotGuard(std::atomic<bool>& InFlight) noexcept
                : InFlight_(&InFlight), Acquired_(!InFlight.exchange(true, std::memory_order_acq_rel))
            {
            }

            /** @brief 离开作用域时释放已占用的槽位。 */
            ~KdfSlotGuard() noexcept
            {
                if (Acquired_ && InFlight_ != nullptr)
                {
                    InFlight_->store(false, std::memory_order_release);
                }
            }

            KdfSlotGuard(const KdfSlotGuard&) = delete;
            auto operator=(const KdfSlotGuard&) -> KdfSlotGuard& = delete;

            /** @brief 查询是否成功取得槽位。 */
            [[nodiscard]] auto Acquired() const noexcept
                -> bool
            {
                return Acquired_;
            }

        private:
            std::atomic<bool>* InFlight_{nullptr};
            bool Acquired_{false};
        };

        /** @brief 计算定长字节数组的 SHA-256 摘要。 */
        [[nodiscard]] auto HashTokenBytes(const std::span<const std::uint8_t> Bytes) noexcept
            -> std::array<std::uint8_t, 32>
        {
            std::array<std::uint8_t, 32> Digest{};
            SHA256(Bytes.data(), Bytes.size(), Digest.data());
            return Digest;
        }

        /** @brief 严格解析 64 位小写十六进制令牌为 32 字节原始数组。 */
        [[nodiscard]] auto DecodeTokenHex(const std::string_view TokenHex,
            std::array<std::uint8_t, SessionTokenBytes>& Output) noexcept
            -> bool
        {
            if (TokenHex.size() != SessionTokenBytes * 2U)
            {
                return false;
            }
            for (std::size_t Index = 0U; Index < SessionTokenBytes; ++Index)
            {
                const char HighChar = TokenHex[Index * 2U];
                const char LowChar = TokenHex[Index * 2U + 1U];
                const bool HighUpper = HighChar >= 'A' && HighChar <= 'F';
                const bool LowUpper = LowChar >= 'A' && LowChar <= 'F';
                if (HighUpper || LowUpper)
                {
                    return false;
                }
                const int High = Prism::Text::HexNibble(HighChar);
                const int Low = Prism::Text::HexNibble(LowChar);
                if (High < 0 || Low < 0)
                {
                    return false;
                }
                Output[Index] = static_cast<std::uint8_t>((High << 4) | Low);
            }
            return true;
        }

        /** @brief 计算从当前时刻到截止时刻的向上取整剩余秒数，最小返回 1。 */
        [[nodiscard]] auto RemainingRetrySeconds(const SessionStore::TimePoint Now,
            const SessionStore::TimePoint Until) noexcept
            -> std::uint64_t
        {
            if (Until <= Now)
            {
                return 0ULL;
            }
            const auto RemainingMs =
                std::chrono::duration_cast<std::chrono::milliseconds>(Until - Now).count();
            if (RemainingMs <= 0)
            {
                return 1ULL;
            }
            return static_cast<std::uint64_t>((RemainingMs + 999) / 1000);
        }

        /** @brief 计算从当前时刻到截止时刻的向下取整剩余秒数。 */
        [[nodiscard]] auto RemainingSecondsFloor(const SessionStore::TimePoint Now,
            const SessionStore::TimePoint Until) noexcept
            -> std::uint64_t
        {
            if (Until <= Now)
            {
                return 0ULL;
            }
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(Until - Now).count());
        }

        /** @brief 计算重复触发封禁后的指数退避封禁秒数。 */
        [[nodiscard]] auto EscalatedBanSeconds(const std::chrono::seconds BaseDuration,
            const std::uint32_t Strikes) noexcept
            -> std::uint64_t
        {
            const std::uint64_t Base = static_cast<std::uint64_t>(std::max<std::int64_t>(1, BaseDuration.count()));
            std::uint32_t RawShift = 0U;
            if (Strikes > 0U)
            {
                RawShift = Strikes - 1U;
            }
            const std::uint32_t Shift = std::min<std::uint32_t>(RawShift, 16U);
            const std::uint64_t Factor = 1ULL << Shift;
            if (Base > MaxBanEscalationSeconds / Factor)
            {
                return MaxBanEscalationSeconds;
            }
            return std::min(Base * Factor, MaxBanEscalationSeconds);
        }

        /** @brief 计算硬封禁前的渐进式退避秒数（1s, 2s, 4s... 上限 30s）。 */
        [[nodiscard]] auto SoftBackoffSeconds(const std::uint32_t Failures) noexcept
            -> std::uint64_t
        {
            if (Failures == 0U)
            {
                return 0ULL;
            }
            const std::uint32_t Shift = std::min<std::uint32_t>(Failures - 1U, 6U);
            return std::min<std::uint64_t>(1ULL << Shift, MaxSoftBackoffSeconds);
        }

        /** @brief 判断会话在给定时刻是否已达绝对过期或空闲过期。 */
        template <typename EntryType>
        [[nodiscard]] auto IsSessionExpired(const EntryType& Entry, const SessionStore::TimePoint Now,
            const std::chrono::seconds IdleTimeout) noexcept
            -> bool
        {
            if (Now >= Entry.ExpiresAt)
            {
                return true;
            }
            return Now - Entry.LastUsedAt >= IdleTimeout;
        }

        /** @brief 安全擦除并重置单个会话槽位。 */
        template <typename EntryType>
        auto ClearSessionEntry(EntryType& Entry) noexcept
            -> void
        {
            OPENSSL_cleanse(Entry.TokenHash.data(), Entry.TokenHash.size());
            Entry.SessionId.clear();
            Entry.PeerKey = {};
            Entry.Active = false;
        }

        /** @brief 返回去除了重复项且夹紧范围的会话策略。 */
        [[nodiscard]] auto NormalizePolicy(SessionPolicy Policy) noexcept
            -> SessionPolicy
        {
            if (Policy.IdleTimeout < std::chrono::seconds{1})
            {
                Policy.IdleTimeout = std::chrono::seconds{900};
            }
            if (Policy.MaxLifetime < Policy.IdleTimeout)
            {
                Policy.MaxLifetime = Policy.IdleTimeout;
            }
            if (Policy.MaxActiveSessions == 0U)
            {
                Policy.MaxActiveSessions = 1U;
            }
            if (Policy.MaxActiveSessions > 64U)
            {
                Policy.MaxActiveSessions = 64U;
            }
            if (Policy.MaxAuthFailures == 0U)
            {
                Policy.MaxAuthFailures = 1U;
            }
            if (Policy.AuthBanDuration < std::chrono::seconds{1})
            {
                Policy.AuthBanDuration = std::chrono::seconds{60};
            }
            if (Policy.GlobalLockThreshold == 0U)
            {
                Policy.GlobalLockThreshold = 1U;
            }
            if (Policy.GlobalLockDuration < std::chrono::seconds{1})
            {
                Policy.GlobalLockDuration = std::chrono::seconds{300};
            }
            return Policy;
        }

    } // namespace

    SessionStore::SessionStore(Options OptionsValue)
        : Verifier_(std::move(OptionsValue.Verifier)), Policy_(NormalizePolicy(OptionsValue.Policy)),
          OnAudit_(std::move(OptionsValue.OnAudit))
    {
        Sessions_.resize(Policy_.MaxActiveSessions);
    }

    SessionStore::~SessionStore() noexcept
    {
        if (KdfPool_)
        {
            KdfPool_->join();
            KdfPool_.reset();
        }
        std::lock_guard Lock(Mutex_);
        for (auto& Entry : Sessions_)
        {
            ClearSessionEntry(Entry);
        }
    }

    auto SessionStore::IsConfigured() const noexcept
        -> bool
    {
        return Verifier_.Valid();
    }

    auto SessionStore::Login(const std::string_view Password, const boost::asio::ip::address& Peer)
        -> LoginOutcome
    {
        return LoginAt(Password, Peer, std::chrono::steady_clock::now());
    }

    auto SessionStore::LoginAsync(std::string Password, const boost::asio::ip::address& Peer)
        -> boost::asio::awaitable<LoginOutcome>
    {
        auto WipePassword = [&Password]() noexcept -> void
        {
            if (!Password.empty())
            {
                OPENSSL_cleanse(Password.data(), Password.size());
                Password.clear();
            }
        };
        if (KdfInFlight_.load(std::memory_order_acquire))
        {
            WipePassword();
            LoginOutcome Busy;
            Busy.Status = LoginStatus::Busy;
            Busy.RetryAfterSeconds = 1ULL;
            EmitAudit({AuthAuditKind::LoginBusy, Peer.to_string(), {}, 1ULL});
            co_return Busy;
        }
        boost::asio::thread_pool* Pool = nullptr;
        {
            std::lock_guard Lock(KdfPoolMutex_);
            if (!KdfPool_)
            {
                KdfPool_ = std::make_unique<boost::asio::thread_pool>(1U);
            }
            Pool = KdfPool_.get();
        }
        auto Outcome = co_await boost::asio::co_spawn(
            Pool->get_executor(),
            [this, Secret = std::move(Password), Peer]() mutable -> boost::asio::awaitable<LoginOutcome>
            {
                auto Result = Login(Secret, Peer);
                if (!Secret.empty())
                {
                    OPENSSL_cleanse(Secret.data(), Secret.size());
                    Secret.clear();
                }
                co_return Result;
            },
            boost::asio::use_awaitable);
        co_return Outcome;
    }

    auto SessionStore::CheckThrottleLocked(const Prism::Foundation::IngressAddressKey& Key,
        const TimePoint Now) const noexcept
        -> std::uint64_t
    {
        if (GlobalLockedUntil_ > Now)
        {
            return RemainingRetrySeconds(Now, GlobalLockedUntil_);
        }
        for (const auto& Entry : Peers_)
        {
            if (Entry.Key == Key && Entry.BlockedUntil > Now)
            {
                return RemainingRetrySeconds(Now, Entry.BlockedUntil);
            }
        }
        return 0ULL;
    }

    auto SessionStore::RecordFailureLocked(const Prism::Foundation::IngressAddressKey& Key,
        const TimePoint Now, bool& TriggeredGlobalLock)
        -> std::uint64_t
    {
        auto& State = FindOrInsertPeerLocked(Key, Now);
        State.LastSeen = Now;
        ++State.ConsecutiveFailures;
        std::uint64_t RetryAfter = 0ULL;
        if (State.ConsecutiveFailures >= Policy_.MaxAuthFailures)
        {
            ++State.BanStrikes;
            State.ConsecutiveFailures = 0U;
            RetryAfter = EscalatedBanSeconds(Policy_.AuthBanDuration, State.BanStrikes);
        }
        else
        {
            RetryAfter = SoftBackoffSeconds(State.ConsecutiveFailures);
        }
        State.BlockedUntil = Now + std::chrono::seconds{RetryAfter};
        const bool WindowExpired = GlobalWindowStart_ == TimePoint{} ||
            Now - GlobalWindowStart_ >= Policy_.GlobalLockDuration;
        if (WindowExpired)
        {
            GlobalWindowStart_ = Now;
            GlobalFailures_ = 0U;
        }
        ++GlobalFailures_;
        if (GlobalFailures_ >= Policy_.GlobalLockThreshold)
        {
            GlobalFailures_ = 0U;
            GlobalLockedUntil_ = Now + Policy_.GlobalLockDuration;
            TriggeredGlobalLock = true;
        }
        return RetryAfter;
    }

    auto SessionStore::InsertSessionLocked(const SessionEntry& NewEntry, const TimePoint Now) noexcept
        -> void
    {
        for (auto& Entry : Peers_)
        {
            if (Entry.Key == NewEntry.PeerKey)
            {
                Entry.ConsecutiveFailures = 0U;
                Entry.BanStrikes = 0U;
                Entry.BlockedUntil = TimePoint{};
                break;
            }
        }
        SweepExpiredLocked(Now);
        SessionEntry* Target = nullptr;
        for (auto& Entry : Sessions_)
        {
            if (!Entry.Active)
            {
                Target = &Entry;
                break;
            }
        }
        if (Target == nullptr)
        {
            Target = &Sessions_.front();
            for (auto& Entry : Sessions_)
            {
                if (Entry.LastUsedAt < Target->LastUsedAt)
                {
                    Target = &Entry;
                }
            }
            ClearSessionEntry(*Target);
        }
        *Target = NewEntry;
    }

    auto SessionStore::LoginAt(const std::string_view Password, const boost::asio::ip::address& Peer,
        const TimePoint Now)
        -> LoginOutcome
    {
        LoginOutcome Outcome;
        if (!Verifier_.Valid())
        {
            Outcome.Status = LoginStatus::Unauthorized;
            return Outcome;
        }
        const auto PeerKey = Prism::Foundation::IngressGuard::NormalizeAddress(Peer);
        const auto PeerText = Peer.to_string();
        {
            std::lock_guard Lock(Mutex_);
            Outcome.RetryAfterSeconds = CheckThrottleLocked(PeerKey, Now);
        }
        if (Outcome.RetryAfterSeconds > 0ULL)
        {
            Outcome.Status = LoginStatus::RateLimited;
            EmitAudit({AuthAuditKind::LoginRateLimited, PeerText, {}, Outcome.RetryAfterSeconds});
            return Outcome;
        }
        KdfSlotGuard KdfSlot(KdfInFlight_);
        if (!KdfSlot.Acquired())
        {
            Outcome.Status = LoginStatus::Busy;
            Outcome.RetryAfterSeconds = 1ULL;
            EmitAudit({AuthAuditKind::LoginBusy, PeerText, {}, 1ULL});
            return Outcome;
        }
        if (!Prism::Crypto::VerifyPassword(Verifier_, Password))
        {
            bool TriggeredGlobalLock = false;
            std::uint64_t RetryAfter = 0ULL;
            {
                std::lock_guard Lock(Mutex_);
                RetryAfter = RecordFailureLocked(PeerKey, Now, TriggeredGlobalLock);
            }
            EmitAudit({AuthAuditKind::LoginFailed, PeerText, {}, RetryAfter});
            if (TriggeredGlobalLock)
            {
                EmitAudit({AuthAuditKind::LoginGlobalLocked, PeerText, {},
                    static_cast<std::uint64_t>(Policy_.GlobalLockDuration.count())});
            }
            Outcome.Status = LoginStatus::Unauthorized;
            return Outcome;
        }
        std::array<std::uint8_t, SessionTokenBytes> RawToken{};
        std::array<std::uint8_t, SessionIdBytes> RawId{};
        const auto TokenRand = Prism::Crypto::FillRandom(RawToken);
        const auto IdRand = Prism::Crypto::FillRandom(RawId);
        if (!TokenRand || !IdRand)
        {
            OPENSSL_cleanse(RawToken.data(), RawToken.size());
            OPENSSL_cleanse(RawId.data(), RawId.size());
            Outcome.Status = LoginStatus::Busy;
            Outcome.RetryAfterSeconds = 1ULL;
            return Outcome;
        }
        SessionEntry NewEntry;
        NewEntry.TokenHash = HashTokenBytes(RawToken);
        auto TokenHexArray = Prism::Text::EncodeHexLowerArray(RawToken);
        ScopedCharArrayWiper TokenHexWiper{TokenHexArray};
        const auto IdHexArray = Prism::Text::EncodeHexLowerArray(RawId);
        OPENSSL_cleanse(RawToken.data(), RawToken.size());
        OPENSSL_cleanse(RawId.data(), RawId.size());
        NewEntry.SessionId.assign(IdHexArray.data(), IdHexArray.size());
        NewEntry.PeerKey = PeerKey;
        NewEntry.CreatedAt = Now;
        NewEntry.LastUsedAt = Now;
        NewEntry.ExpiresAt = Now + Policy_.MaxLifetime;
        NewEntry.Active = true;
        {
            std::lock_guard Lock(Mutex_);
            InsertSessionLocked(NewEntry, Now);
        }
        EmitAudit({AuthAuditKind::LoginSucceeded, PeerText, NewEntry.SessionId, 0ULL});
        Outcome.Status = LoginStatus::Ok;
        Outcome.SessionToken.assign(TokenHexArray.data(), TokenHexArray.size());
        Outcome.SessionId = std::move(NewEntry.SessionId);
        Outcome.ExpiresInSeconds = static_cast<std::uint64_t>(Policy_.MaxLifetime.count());
        Outcome.IdleTimeoutSeconds = static_cast<std::uint64_t>(Policy_.IdleTimeout.count());
        return Outcome;
    }

    auto SessionStore::Authenticate(const std::string_view TokenHex, const boost::asio::ip::address& Peer)
        -> std::optional<AuthSessionView>
    {
        return AuthenticateAt(TokenHex, Peer, std::chrono::steady_clock::now());
    }

    auto SessionStore::AuthenticateAt(const std::string_view TokenHex, const boost::asio::ip::address& Peer,
        const TimePoint Now)
        -> std::optional<AuthSessionView>
    {
        std::array<std::uint8_t, SessionTokenBytes> RawToken{};
        if (!DecodeTokenHex(TokenHex, RawToken))
        {
            OPENSSL_cleanse(RawToken.data(), RawToken.size());
            return std::nullopt;
        }
        const auto CandidateHash = HashTokenBytes(RawToken);
        OPENSSL_cleanse(RawToken.data(), RawToken.size());
        const auto PeerKey = Prism::Foundation::IngressGuard::NormalizeAddress(Peer);

        std::lock_guard Lock(Mutex_);
        SweepExpiredLocked(Now);
        SessionEntry* Matched = nullptr;
        for (auto& Entry : Sessions_)
        {
            if (!Entry.Active)
            {
                continue;
            }
            const bool HashEqual = CRYPTO_memcmp(Entry.TokenHash.data(), CandidateHash.data(),
                CandidateHash.size()) == 0;
            const bool PeerEqual = Entry.PeerKey == PeerKey;
            if (HashEqual && PeerEqual)
            {
                Matched = &Entry;
            }
        }
        if (Matched == nullptr)
        {
            return std::nullopt;
        }
        Matched->LastUsedAt = Now;
        const auto AbsoluteRemaining = RemainingSecondsFloor(Now, Matched->ExpiresAt);
        const auto IdleRemaining = std::min(AbsoluteRemaining,
            static_cast<std::uint64_t>(Policy_.IdleTimeout.count()));
        return AuthSessionView{Matched->SessionId, AbsoluteRemaining, IdleRemaining};
    }

    auto SessionStore::Logout(const std::string_view TokenHex, const boost::asio::ip::address& Peer)
        -> bool
    {
        std::array<std::uint8_t, SessionTokenBytes> RawToken{};
        if (!DecodeTokenHex(TokenHex, RawToken))
        {
            OPENSSL_cleanse(RawToken.data(), RawToken.size());
            return false;
        }
        const auto CandidateHash = HashTokenBytes(RawToken);
        OPENSSL_cleanse(RawToken.data(), RawToken.size());
        const auto PeerKey = Prism::Foundation::IngressGuard::NormalizeAddress(Peer);

        std::string RemovedId;
        {
            std::lock_guard Lock(Mutex_);
            for (auto& Entry : Sessions_)
            {
                if (!Entry.Active)
                {
                    continue;
                }
                const bool HashEqual = CRYPTO_memcmp(Entry.TokenHash.data(), CandidateHash.data(),
                    CandidateHash.size()) == 0;
                const bool PeerEqual = Entry.PeerKey == PeerKey;
                if (HashEqual && PeerEqual)
                {
                    RemovedId = Entry.SessionId;
                    ClearSessionEntry(Entry);
                    break;
                }
            }
        }
        if (RemovedId.empty())
        {
            return false;
        }
        EmitAudit({AuthAuditKind::LoggedOut, Peer.to_string(), RemovedId, 1ULL});
        return true;
    }

    auto SessionStore::RevokeAll(const boost::asio::ip::address& Peer)
        -> std::size_t
    {
        std::size_t RevokedCount = 0U;
        {
            std::lock_guard Lock(Mutex_);
            for (auto& Entry : Sessions_)
            {
                if (Entry.Active)
                {
                    ClearSessionEntry(Entry);
                    ++RevokedCount;
                }
            }
        }
        EmitAudit({AuthAuditKind::RevokedAll, Peer.to_string(), {}, RevokedCount});
        return RevokedCount;
    }

    auto SessionStore::NotifyTokenRejected(const boost::asio::ip::address& Peer)
        -> void
    {
        EmitAudit({AuthAuditKind::TokenRejected, Peer.to_string(), {}, 1ULL});
    }

    auto SessionStore::SweepExpiredLocked(const TimePoint Now) noexcept
        -> void
    {
        for (auto& Entry : Sessions_)
        {
            if (Entry.Active && IsSessionExpired(Entry, Now, Policy_.IdleTimeout))
            {
                ClearSessionEntry(Entry);
            }
        }
    }

    auto SessionStore::FindOrInsertPeerLocked(const Prism::Foundation::IngressAddressKey& Key,
        const TimePoint Now)
        -> PeerThrottle&
    {
        for (auto& Entry : Peers_)
        {
            if (Entry.Key == Key)
            {
                return Entry;
            }
        }
        if (Peers_.size() < MaxTrackedPeers)
        {
            Peers_.push_back(PeerThrottle{.Key = Key, .LastSeen = Now});
            return Peers_.back();
        }
        PeerThrottle* Evict = nullptr;
        for (auto& Entry : Peers_)
        {
            if (Entry.BlockedUntil <= Now)
            {
                if (Evict == nullptr || Entry.LastSeen < Evict->LastSeen)
                {
                    Evict = &Entry;
                }
            }
        }
        if (Evict == nullptr)
        {
            Evict = &Peers_.front();
            for (auto& Entry : Peers_)
            {
                if (Entry.LastSeen < Evict->LastSeen)
                {
                    Evict = &Entry;
                }
            }
        }
        *Evict = PeerThrottle{.Key = Key, .LastSeen = Now};
        return *Evict;
    }

    auto SessionStore::EmitAudit(const AuthAuditEvent& Event) noexcept
        -> void
    {
        if (!OnAudit_)
        {
            return;
        }
        try
        {
            OnAudit_(Event);
        }
        catch (...)
        {
        }
    }

} // namespace Prism::Operations
