/**
 * @file CacheResult.hpp
 * @brief Resolver 缓存与独占返回地址列表之间的转换 owner。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Dns/Message/AddrList.hpp>
#include <Prism/Network/Dns/Message/QueryKey.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <utility>

namespace Prism::Network::Dns::Detail
{
    /** @brief Resolver 缓存转换 owner 的实际资源与策略快照。 */
    struct ResolverCacheView final
    {
        /** @brief 借用的 Resolver 缓存，须覆盖转换 owner 的使用期。 */
        Cache& CacheOwner;
        /** @brief 保护缓存并发读写的读写锁。 */
        std::shared_mutex& CacheGate;
        /** @brief 借用的地址溢出字节池。 */
        Memory::BytePool& Pool;
        /** @brief 是否允许读取和写入缓存。 */
        bool CacheEnabled;
        /** @brief 超时失败是否允许写入负缓存。 */
        bool NegativeOnTimeout;
        /** @brief 借用的缓存命中计数，须覆盖转换 owner 的使用期。 */
        std::atomic<std::uint64_t>& HitCount;
    };

    /**
     * @brief 在缓存事实与独占 typed 解析输出之间执行有界转换。
     * @details 不拥有 Cache 或 Pool。
     * @note 调用方须在 Resolver 串行 executor 访问；返回地址列表的池块租约随列表存活。
     */
    class CacheResult final
    {
    public:
        /**
         * @brief 保存缓存、字节池和命中计数的借用及策略值。
         * @param View 按值接收的资源引用与配置；被引用对象须覆盖本 owner 使用期。
         */
        explicit CacheResult(ResolverCacheView View) noexcept
            : Cache_(View.CacheOwner), CacheGate_(View.CacheGate), Pool_(View.Pool),
              CacheEnabled_(View.CacheEnabled), NegativeOnTimeout_(View.NegativeOnTimeout),
              HitCount_(View.HitCount)
        {
        }

        /**
         * @brief 把地址范围写入独占的有界地址列表。
         * @tparam AddressRange 可遍历的地址范围类型。
         * @param Addresses 调用期间借用的地址范围。
         * @return 成功返回拥有地址及池块租约的列表；追加失败返回对应错误。
         */
        template <typename AddressRange>
        [[nodiscard]] auto MakeAddressList(const AddressRange& Addresses)
            -> std::expected<AddrList, Prism::Fault::Failure>
        {
            AddrList Result;
            for (const auto& Address : Addresses)
            {
                const auto Appended = Result.TryAppend(Address, Pool_);
                if (!Appended)
                {
                    return std::unexpected(Appended.error());
                }
            }
            return Result;
        }

        /**
         * @brief 读取并转换正缓存或负缓存。
         * @param Name 调用期间借用的查询名称。
         * @return 未启用或未命中返回空值；负命中返回 DnsFailed，正命中返回地址列表或转换错误。
         */
        [[nodiscard]] auto Read(const std::string& Name)
            -> std::optional<std::expected<AddrList, Prism::Fault::Failure>>
        {
            if (!CacheEnabled_)
            {
                return std::nullopt;
            }
            std::optional<IpList> Cached;
            {
                std::unique_lock Lock(CacheGate_);
                Cached = Cache_.Get(Name, static_cast<std::uint16_t>(QType::A));
            }
            if (!Cached)
            {
                return std::nullopt;
            }
            HitCount_.fetch_add(1U, std::memory_order_relaxed);
            if (Cached->empty())
            {
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}})};
            }
            return MakeAddressList(*Cached);
        }

        /**
         * @brief 在调用方线程通过共享锁无 strand 切换读取缓存命中，并按采样频率无阻塞提升 LRU。
         * @param Name 调用期间借用的已规范化域名。
         * @return 命中返回地址列表或负缓存错误；未命中返回空值。
         * @note 严格每次提升仅由独占 Read 路径保证；并发快读每 8 次命中尝试无阻塞 try_to_lock 提升，不阻塞尾延迟。
         */
        [[nodiscard]] auto PeekConcurrent(const std::string_view Name)
            -> std::optional<std::expected<AddrList, Prism::Fault::Failure>>
        {
            if (!CacheEnabled_)
            {
                return std::nullopt;
            }
            std::optional<IpList> Cached;
            {
                std::shared_lock Lock(CacheGate_);
                Cached = Cache_.Peek(Name, static_cast<std::uint16_t>(QType::A));
            }
            if (!Cached)
            {
                return std::nullopt;
            }
            const auto Hits = HitCount_.fetch_add(1U, std::memory_order_relaxed) + 1U;
            if ((Hits & 7U) == 0U)
            {
                std::unique_lock PromoteLock(CacheGate_, std::try_to_lock);
                if (PromoteLock.owns_lock())
                {
                    Cache_.Touch(Name, static_cast<std::uint16_t>(QType::A));
                }
            }
            if (Cached->empty())
            {
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}})};
            }
            return MakeAddressList(*Cached);
        }

        /**
         * @brief 按正缓存 TTL 策略存储地址值。
         * @tparam AddressRange 可遍历的地址范围类型。
         * @param Name 调用期间借用的查询名称。
         * @param Addresses 调用期间借用的地址范围；存储时复制。
         * @param Ttl 缓存生存时间；非正值不写入。
         * @note 缓存未启用时不写入；底层缓存可进一步调整 TTL。
         */
        template <typename AddressRange>
        auto StorePositive(const std::string& Name, const AddressRange& Addresses,
            const std::chrono::seconds Ttl)
            -> void
        {
            if (!CacheEnabled_ || Ttl <= std::chrono::seconds::zero())
            {
                return;
            }
            PutInput Input;
            Input.Domain = Name;
            Input.QType = static_cast<std::uint16_t>(QType::A);
            Input.Ips.assign(Addresses.begin(), Addresses.end());
            Input.Ttl = Ttl;
            std::unique_lock Lock(CacheGate_);
            Cache_.Put(Input);
        }

        /**
         * @brief 根据配置写入负缓存。
         * @param Name 调用期间借用的查询名称。
         * @param Failure 调用期间借用的查询失败，用于识别超时。
         * @note 缓存未启用或禁止缓存超时时不写入。
         */
        auto StoreNegative(const std::string& Name, const Prism::Fault::Failure& Failure)
            -> void
        {
            if (!CacheEnabled_ || (!NegativeOnTimeout_ && Failure.Code == Prism::Fault::Code::Timeout))
            {
                return;
            }
            std::unique_lock Lock(CacheGate_);
            Cache_.PutNegative(Name, static_cast<std::uint16_t>(QType::A));
        }

    private:
        /** @brief 借用的 Resolver 缓存。 */
        Cache& Cache_;
        /** @brief 保护缓存并发读写的读写锁。 */
        std::shared_mutex& CacheGate_;
        /** @brief 借用的地址溢出字节池。 */
        Memory::BytePool& Pool_;
        /** @brief 是否启用缓存读写。 */
        bool CacheEnabled_;
        /** @brief 是否缓存超时导致的负结果。 */
        bool NegativeOnTimeout_;
        /** @brief 借用的缓存命中计数。 */
        std::atomic<std::uint64_t>& HitCount_;
    };
} // namespace Prism::Network::Dns::Detail
