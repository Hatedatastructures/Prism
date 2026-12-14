/**
 * @file IngressGuard.hpp
 * @brief 按源 IP 前缀实施并发、速率与认证失败封禁保护的准入守卫。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>

#include <boost/asio/ip/address.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Foundation
{
    class IngressGuard;

    /** @brief 标准化后的客户端地址前缀键；IPv6 归并到 /64 前缀。 */
    struct IngressAddressKey final
    {
        /** @brief 前缀字节，IPv4 使用前 4 字节，IPv6 使用前 8 字节。 */
        std::array<std::uint8_t, 16> Bytes{};
        /** @brief 是否为 IPv6 前缀。 */
        bool IsV6{false};

        /**
         * @brief 比较两个标准地址前缀键是否相等。
         * @param 1 参与比较的地址前缀键。
         * @return 字节与协议族一致返回 true，否则返回 false。
         */
        [[nodiscard]] auto operator==(const IngressAddressKey&) const noexcept -> bool = default;
    };

    /** @brief 准入守卫的限流、并发与认证失败惩罚参数。 */
    struct IngressGuardConfig final
    {
        /** @brief 单源 IP 前缀允许的最大并发连接数；0 表示不限。 */
        std::size_t MaxConcurrentPerIp{0};
        /** @brief 单源 IP 前缀每秒允许的新增准入速率；0 表示不限。 */
        std::uint32_t RatePerSecondPerIp{0};
        /** @brief 单源 IP 前缀的突发令牌容量；0 表示按速率默认。 */
        std::uint32_t BurstPerIp{0};
        /** @brief 触发临时封禁所需的连续认证失败次数；0 表示不封禁。 */
        std::uint32_t AuthFailureThreshold{0};
        /** @brief 触发封禁后的冷却时长。 */
        std::chrono::seconds AuthBanDuration{std::chrono::seconds{60}};
        /** @brief 状态表追踪的最大独立 IP 前缀数量。 */
        std::size_t MaxTrackedIps{65536};
        /** @brief 空闲状态条目的驱逐过期时长。 */
        std::chrono::seconds IdleEntryTtl{std::chrono::seconds{300}};

        /**
         * @brief 判断是否至少启用了一项限流、并发或封禁策略。
         * @return 任一阈值大于零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Enabled() const noexcept
            -> bool;
    };

    /** @brief 绑定单次入站连接并发名额的独占 RAII 租约。 */
    class IngressLease final
    {
    public:
        /** @brief 构造空租约，不持有并发计数。 */
        IngressLease() noexcept = default;

        /** @brief 释放仍持有的源 IP 并发名额。 */
        ~IngressLease() noexcept;

        /**
         * @brief 禁止复制并发租约。
         * @param 1 被禁止复制的租约。
         */
        IngressLease(const IngressLease&) = delete;

        /**
         * @brief 禁止复制赋值并发租约。
         * @param 1 被禁止复制的租约。
         * @return 该操作已禁用。
         */
        auto operator=(const IngressLease&) -> IngressLease& = delete;

        /**
         * @brief 移交并发租约所有权。
         * @param Other 原租约，移动后置空。
         */
        IngressLease(IngressLease&& Other) noexcept;

        /**
         * @brief 移动赋值前先释放当前名额，再接管新租约。
         * @param Other 原租约，移动后置空。
         * @return 当前租约自身引用。
         */
        auto operator=(IngressLease&& Other) noexcept
            -> IngressLease&;

        /** @brief 主动归还持有的并发名额。 */
        auto Release() noexcept
            -> void;

        /**
         * @brief 查询本租约是否正在追踪活动连接计数。
         * @return 持有有效名额时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Active() const noexcept
            -> bool;

    private:
        friend class IngressGuard;

        /** @brief 绑定守卫与地址前缀键以在析构时归还名额。 */
        IngressLease(std::shared_ptr<IngressGuard> Guard, const IngressAddressKey& Key) noexcept;

        /** @brief 负责接收归还通知的守卫实例。 */
        std::shared_ptr<IngressGuard> Guard_;
        /** @brief 对应的标准化地址前缀键。 */
        IngressAddressKey Key_{};
        /** @brief 是否仍持有未归还的并发名额。 */
        bool Active_{false};
    };

    /** @brief 按源 IP 前缀维护分片状态的抗滥用准入守卫。 */
    class IngressGuard final : public std::enable_shared_from_this<IngressGuard>
    {
    public:
        /** @brief 使用指定策略构造准入守卫实例。 */
        explicit IngressGuard(IngressGuardConfig Config = {});

        /** @brief 销毁守卫并释放全部分片状态。 */
        ~IngressGuard();

        /**
         * @brief 创建共享持有的准入守卫实例。
         * @param Config 限流、并发与封禁策略配置。
         * @return 新建的共享守卫指针。
         */
        [[nodiscard]] static auto Create(IngressGuardConfig Config = {})
            -> std::shared_ptr<IngressGuard>;

        /**
         * @brief 将来源 IP 归并为统一前缀键（解包 IPv4-mapped，IPv6 取 /64）。
         * @param Address 原始对端 IP 地址。
         * @return 标准化后的前缀键。
         */
        [[nodiscard]] static auto NormalizeAddress(const boost::asio::ip::address& Address) noexcept
            -> IngressAddressKey;

        /**
         * @brief 查询本守卫是否启用了任意防护策略。
         * @return 已启用返回 true，未启用返回 false。
         */
        [[nodiscard]] auto IsEnabled() const noexcept
            -> bool;

        /**
         * @brief 按当前单调时钟尝试为来源 IP 准入连接或报文。
         * @param Address 对端源 IP 地址。
         * @return 允许时返回并发租约；被封禁返回 Forbidden，超限返回 ResourceUnavailable。
         */
        [[nodiscard]] auto TryAdmit(const boost::asio::ip::address& Address)
            -> std::expected<IngressLease, Prism::Fault::Code>;

        /**
         * @brief 按指定单调时间尝试为来源 IP 准入（供确定性测试调用）。
         * @param Address 对端源 IP 地址。
         * @param Now 当前单调时钟时刻。
         * @return 允许时返回并发租约；被封禁返回 Forbidden，超限返回 ResourceUnavailable。
         */
        [[nodiscard]] auto TryAdmitAt(const boost::asio::ip::address& Address,
            std::chrono::steady_clock::time_point Now)
            -> std::expected<IngressLease, Prism::Fault::Code>;

        /**
         * @brief 按当前单调时钟记录一次认证或握手失败。
         * @param Address 对端源 IP 地址。
         * @return 此次失败触发临时封禁时返回 true，否则返回 false。
         */
        auto RecordFailure(const boost::asio::ip::address& Address)
            -> bool;

        /**
         * @brief 按指定单调时间记录一次认证或握手失败。
         * @param Address 对端源 IP 地址。
         * @param Now 当前单调时钟时刻。
         * @return 此次失败触发临时封禁时返回 true，否则返回 false。
         */
        auto RecordFailureAt(const boost::asio::ip::address& Address,
            std::chrono::steady_clock::time_point Now)
            -> bool;

        /**
         * @brief 在认证成功后清零该来源 IP 的连续失败计数。
         * @param Address 对端源 IP 地址。
         */
        auto RecordSuccess(const boost::asio::ip::address& Address)
            -> void;

        /**
         * @brief 按协议认证结果更新源地址的连续失败计数。
         * @param Address 同步借用的已验证对端地址。
         * @param Result 入站协议的认证结果。
         * @return 本次凭据拒绝触发封禁或地址已处于封禁时返回 true，否则返回 false。
         */
        [[nodiscard]] auto RecordAuthentication(const boost::asio::ip::address& Address, Prism::Fault::Code Result)
            -> bool;

        /**
         * @brief 查询来源 IP 在当前时刻是否处于封禁期。
         * @param Address 对端源 IP 地址。
         * @return 处于封禁期返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsBanned(const boost::asio::ip::address& Address) const
            -> bool;

        /**
         * @brief 查询来源 IP 在指定时刻是否处于封禁期。
         * @param Address 对端源 IP 地址。
         * @param Now 当前单调时钟时刻。
         * @return 处于封禁期返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsBannedAt(const boost::asio::ip::address& Address,
            std::chrono::steady_clock::time_point Now) const
            -> bool;

    private:
        friend class IngressLease;

        /** @brief 分片存储的内部实现状态。 */
        struct State;

        /** @brief 租约释放时扣减指定前缀的活动连接计数。 */
        auto ReleaseConcurrency(const IngressAddressKey& Key) noexcept
            -> void;

        /** @brief 独占持有的分片表与策略配置。 */
        std::unique_ptr<State> State_;
    };
} // namespace Prism::Foundation
