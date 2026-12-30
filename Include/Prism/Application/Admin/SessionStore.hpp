/**
 * @file SessionStore.hpp
 * @brief 管理 API 管理员会话存储、防暴力破解、全局锁定与 KDF 并发保护。
 */

#pragma once

#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/thread_pool.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Operations
{

    /** @brief 管理认证状态迁移对应的安全审计事件类别。 */
    enum class AuthAuditKind : std::uint8_t
    {
        /** @brief 管理员密码校验通过并签发新会话。 */
        LoginSucceeded,
        /** @brief 管理员密码校验失败。 */
        LoginFailed,
        /** @brief 登录请求命中源 IP 冷却或封禁。 */
        LoginRateLimited,
        /** @brief 登录失败达到全局阈值，已触发全局锁定。 */
        LoginGlobalLocked,
        /** @brief 密码派生槽位已占满，本次登录被背压拒绝。 */
        LoginBusy,
        /** @brief 接口调用提供的 Bearer 会话令牌无效、过期或来源不匹配。 */
        TokenRejected,
        /** @brief 当前管理员会话已主动注销。 */
        LoggedOut,
        /** @brief 管理员主动吊销全部活跃会话。 */
        RevokedAll,
    };

    /** @brief 已脱敏的管理认证审计事实，不含密码或会话令牌。 */
    struct AuthAuditEvent final
    {
        /** @brief 审计事件类型。 */
        AuthAuditKind Kind{AuthAuditKind::LoginFailed};
        /** @brief 触发事件的来源地址文本。 */
        std::string Peer;
        /** @brief 关联的非秘密会话标识。 */
        std::string SessionId;
        /** @brief 附加计数（如重试秒数或已吊销会话数）。 */
        std::uint64_t Count{0U};
    };

    /** @brief 管理员会话期限、容量与防暴力破解策略。 */
    struct SessionPolicy final
    {
        /** @brief 会话空闲过期时长。 */
        std::chrono::seconds IdleTimeout{std::chrono::seconds{900}};
        /** @brief 会话绝对过期时长。 */
        std::chrono::seconds MaxLifetime{std::chrono::seconds{28800}};
        /** @brief 同时允许的最大活跃会话数。 */
        std::size_t MaxActiveSessions{8U};
        /** @brief 触发源 IP 封禁的连续登录失败次数。 */
        std::uint32_t MaxAuthFailures{5U};
        /** @brief 源 IP 基础封禁时长，重复违规按指数递增。 */
        std::chrono::seconds AuthBanDuration{std::chrono::seconds{60}};
        /** @brief 滚动窗口内触发全局锁定的累计登录失败次数。 */
        std::uint32_t GlobalLockThreshold{20U};
        /** @brief 全局锁定持续时长。 */
        std::chrono::seconds GlobalLockDuration{std::chrono::seconds{300}};
    };

    /** @brief 登录校验的结果分类。 */
    enum class LoginStatus : std::uint8_t
    {
        /** @brief 认证成功并签发一次性会话令牌。 */
        Ok,
        /** @brief 密码错误或校验器不可用。 */
        Unauthorized,
        /** @brief 源 IP 冷却中或已触发全局锁定。 */
        RateLimited,
        /** @brief 正在执行其他密码派生任务，暂时拒绝新登录。 */
        Busy,
    };

    /** @brief 管理员登录尝试的返回结果。 */
    struct LoginOutcome final
    {
        /** @brief 本次登录判定状态。 */
        LoginStatus Status{LoginStatus::Unauthorized};
        /** @brief 成功时签发的 64 位小写十六进制会话令牌；仅本次返回。 */
        std::string SessionToken;
        /** @brief 成功时签发的 32 位小写十六进制非秘密会话标识。 */
        std::string SessionId;
        /** @brief 会话绝对有效时长，单位为秒。 */
        std::uint64_t ExpiresInSeconds{0U};
        /** @brief 会话空闲超时时长，单位为秒。 */
        std::uint64_t IdleTimeoutSeconds{0U};
        /** @brief 限流或锁定时建议的最小重试等待秒数。 */
        std::uint64_t RetryAfterSeconds{0U};
    };

    /** @brief 已通过令牌校验的活跃会话只读视图。 */
    struct AuthSessionView final
    {
        /** @brief 非秘密会话标识。 */
        std::string SessionId;
        /** @brief 距离绝对过期的剩余秒数。 */
        std::uint64_t ExpiresInSeconds{0U};
        /** @brief 距离空闲过期的剩余秒数。 */
        std::uint64_t IdleExpiresInSeconds{0U};
    };

    /**
     * @brief 持有管理员密码校验器、有界哈希会话表与防暴力破解状态。
     * @details 仅保存令牌 SHA-256 摘要，销毁时擦除内存。
     */
    class SessionStore final
    {
    public:
        /** @brief 会话与限流使用的单调时钟时刻。 */
        using TimePoint = std::chrono::steady_clock::time_point;
        /** @brief 接收脱敏安全审计事件的回调。 */
        using AuditCallback = std::function<void(const AuthAuditEvent&)>;

        /** @brief 构造会话存储所需的密码校验器、策略与审计回调。 */
        struct Options final
        {
            /** @brief 已解析的 scrypt 管理员密码校验器。 */
            Prism::Crypto::PasswordVerifier Verifier;
            /** @brief 会话期限与防暴力破解策略。 */
            SessionPolicy Policy{};
            /** @brief 可选的审计事件接收回调。 */
            AuditCallback OnAudit{};
        };

        /**
         * @brief 按给定密码校验器和策略初始化会话存储。
         * @param OptionsValue 按值接管的校验器、策略与回调。
         */
        explicit SessionStore(Options OptionsValue);

        /** @brief 擦除所有会话摘要并销毁存储。 */
        ~SessionStore() noexcept;

        /**
         * @brief 禁止复制会话存储。
         * @param 1 被禁止复制的会话存储。
         */
        SessionStore(const SessionStore&) = delete;

        /**
         * @brief 禁止复制赋值会话存储。
         * @param 1 被禁止复制的会话存储。
         * @return 此操作已禁用。
         */
        auto operator=(const SessionStore&) -> SessionStore& = delete;

        /**
         * @brief 查询底层管理员密码校验器是否有效。
         * @return 校验器已就绪时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsConfigured() const noexcept
            -> bool;

        /**
         * @brief 使用当前单调时钟校验管理员密码并签发会话。
         * @param Password 同步借用的候选密码文本。
         * @param Peer 调用方源 IP 地址。
         * @return 包含状态、一次性令牌或退避秒数的登录结果。
         */
        [[nodiscard]] auto Login(std::string_view Password, const boost::asio::ip::address& Peer)
            -> LoginOutcome;

        /**
         * @brief 将 scrypt 密码校验卸载到独立单线程 KDF 池，避免阻塞管理事件循环。
         * @param Password 按值接管的候选密码文本；校验结束后立即安全擦除。
         * @param Peer 调用方源 IP 地址。
         * @return 等待 KDF 校验结束后交付登录结果；已有 KDF 在途时立即返回 Busy。
         */
        [[nodiscard]] auto LoginAsync(std::string Password, const boost::asio::ip::address& Peer)
            -> boost::asio::awaitable<LoginOutcome>;

        /**
         * @brief 使用指定单调时钟时刻校验管理员密码并签发会话（便于确定性测试）。
         * @param Password 同步借用的候选密码文本。
         * @param Peer 调用方源 IP 地址。
         * @param Now 本次检查使用的单调时钟时刻。
         * @return 包含状态、一次性令牌或退避秒数的登录结果。
         */
        [[nodiscard]] auto LoginAt(std::string_view Password, const boost::asio::ip::address& Peer,
            TimePoint Now)
            -> LoginOutcome;

        /**
         * @brief 使用当前单调时钟校验 Bearer 会话令牌并刷新空闲计时。
         * @param TokenHex 同步借用的 64 位小写十六进制令牌文本。
         * @param Peer 调用方源 IP 地址，须与登录来源前缀一致。
         * @return 校验通过返回会话视图，无效、过期或来源失配返回空值。
         */
        [[nodiscard]] auto Authenticate(std::string_view TokenHex, const boost::asio::ip::address& Peer)
            -> std::optional<AuthSessionView>;

        /**
         * @brief 使用指定单调时钟时刻校验 Bearer 会话令牌并刷新空闲计时。
         * @param TokenHex 同步借用的 64 位小写十六进制令牌文本。
         * @param Peer 调用方源 IP 地址，须与登录来源前缀一致。
         * @param Now 本次校验使用的单调时钟时刻。
         * @return 校验通过返回会话视图，无效、过期或来源失配返回空值。
         */
        [[nodiscard]] auto AuthenticateAt(std::string_view TokenHex, const boost::asio::ip::address& Peer,
            TimePoint Now)
            -> std::optional<AuthSessionView>;

        /**
         * @brief 注销当前令牌对应的会话并擦除其摘要槽位。
         * @param TokenHex 同步借用的会话令牌文本。
         * @param Peer 调用方源 IP 地址。
         * @return 找到并注销会话返回 true，否则返回 false。
         */
        [[nodiscard]] auto Logout(std::string_view TokenHex, const boost::asio::ip::address& Peer)
            -> bool;

        /**
         * @brief 立即吊销所有活跃管理员会话并擦除摘要内存。
         * @param Peer 发起操作的来源地址。
         * @return 本次吊销的活跃会话数量。
         */
        [[nodiscard]] auto RevokeAll(const boost::asio::ip::address& Peer)
            -> std::size_t;

        /**
         * @brief 记录一次令牌拒绝审计事件。
         * @param Peer 触发拒绝的来源地址。
         */
        auto NotifyTokenRejected(const boost::asio::ip::address& Peer)
            -> void;

    private:
        /** @brief 单个活跃会话槽位；仅保存令牌 SHA-256 摘要。 */
        struct SessionEntry final
        {
            /** @brief 32 字节会话令牌 SHA-256 摘要。 */
            std::array<std::uint8_t, 32> TokenHash{};
            /** @brief 32 位小写十六进制非秘密会话标识。 */
            std::string SessionId;
            /** @brief 绑定会话的标准化源地址前缀键。 */
            Prism::Foundation::IngressAddressKey PeerKey{};
            /** @brief 会话创建时刻。 */
            TimePoint CreatedAt{};
            /** @brief 最近一次认证成功时刻。 */
            TimePoint LastUsedAt{};
            /** @brief 会话绝对过期时刻。 */
            TimePoint ExpiresAt{};
            /** @brief 槽位是否活跃。 */
            bool Active{false};
        };

        /** @brief 单源 IP 前缀的连续失败与指数退避状态。 */
        struct PeerThrottle final
        {
            /** @brief 标准化源地址前缀键。 */
            Prism::Foundation::IngressAddressKey Key{};
            /** @brief 连续失败次数。 */
            std::uint32_t ConsecutiveFailures{0U};
            /** @brief 历史触发硬封禁次数，用于指数递增冷却。 */
            std::uint32_t BanStrikes{0U};
            /** @brief 当前冷却或封禁截止时刻。 */
            TimePoint BlockedUntil{};
            /** @brief 最近一次记录失败的时刻。 */
            TimePoint LastSeen{};
        };

        /** @brief 检查源 IP 或全局是否处于冷却或封禁期；是则返回剩余秒数。 */
        [[nodiscard]] auto CheckThrottleLocked(const Prism::Foundation::IngressAddressKey& Key,
            TimePoint Now) const noexcept
            -> std::uint64_t;

        /** @brief 记录一次密码错误并更新源 IP 退避与全局锁定状态。 */
        [[nodiscard]] auto RecordFailureLocked(const Prism::Foundation::IngressAddressKey& Key,
            TimePoint Now, bool& TriggeredGlobalLock)
            -> std::uint64_t;

        /** @brief 清零源 IP 失败状态并向会话表写入新会话摘要槽位。 */
        auto InsertSessionLocked(const SessionEntry& Entry, TimePoint Now) noexcept
            -> void;

        /** @brief 检查并清理过期会话。 */
        auto SweepExpiredLocked(TimePoint Now) noexcept
            -> void;

        /** @brief 查找或创建受容量限制的源地址退避状态。 */
        [[nodiscard]] auto FindOrInsertPeerLocked(const Prism::Foundation::IngressAddressKey& Key,
            TimePoint Now)
            -> PeerThrottle&;

        /** @brief 锁外发出审计事件，吞掉回调异常避免中断主路径。 */
        auto EmitAudit(const AuthAuditEvent& Event) noexcept
            -> void;

        /** @brief 已解析的不可变密码校验器。 */
        Prism::Crypto::PasswordVerifier Verifier_;
        /** @brief 会话期限与防暴破策略。 */
        SessionPolicy Policy_{};
        /** @brief 可选的审计回调。 */
        AuditCallback OnAudit_{};
        /** @brief 限制同时仅有一个密码派生任务执行，防止内存耗尽攻击。 */
        std::atomic<bool> KdfInFlight_{false};
        /** @brief 保护会话表与退避状态的互斥锁。 */
        mutable std::mutex Mutex_{};
        /** @brief 有界活跃会话槽位列表。 */
        std::vector<SessionEntry> Sessions_{};
        /** @brief 有界按源地址退避状态列表。 */
        std::vector<PeerThrottle> Peers_{};
        /** @brief 滚动窗口内的全局登录失败计数。 */
        std::uint32_t GlobalFailures_{0U};
        /** @brief 全局失败窗口起始时刻。 */
        TimePoint GlobalWindowStart_{};
        /** @brief 全局锁定截止时刻。 */
        TimePoint GlobalLockedUntil_{};
        /** @brief 保护惰性初始化单线程 KDF 工作池的互斥锁。 */
        std::mutex KdfPoolMutex_{};
        /** @brief 执行异步 scrypt 校验的单线程池。 */
        std::unique_ptr<boost::asio::thread_pool> KdfPool_{};
    };

} // namespace Prism::Operations
