/** @file Cache.hpp @brief DNS 结果缓存的值类型与接口。 */
#pragma once

#include <Prism/Network/Dns/Config.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/container/small_vector.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Network::Dns
{
    /** @brief 缓存容量与 TTL 约束。 */
    struct CacheOptions
    {
        /** @brief 条目数上限；零表示不限制条数。 */
        std::size_t MaxEntries{10000};
        /** @brief 正缓存 TTL 的下限。 */
        std::chrono::seconds TtlMin{0};
        /** @brief 正缓存 TTL 的上限；零表示不设置上限。 */
        std::chrono::seconds TtlMax{86400};
        /** @brief 负缓存的保留时长。 */
        std::chrono::seconds NegativeTtl{30};
        /** @brief 读取过期条目时采用的策略。 */
        StalePolicy Policy{StalePolicy::Discard};
    };

    /** @brief 一次缓存写入的拥有型输入。 */
    struct PutInput
    {
        /** @brief 查询域名。 */
        std::string Domain;
        /** @brief DNS 查询类型。 */
        std::uint16_t QType{};
        /** @brief 要缓存的地址列表。 */
        boost::container::small_vector<boost::asio::ip::address, 4> Ips;
        /** @brief 输入结果的存活时长。 */
        std::chrono::seconds Ttl{0};
        /** @brief 是否将结果作为负缓存保存。 */
        bool Failed{false};
    };

    /** @brief 缓存条目的地址容器。 */
    using IpList = boost::container::small_vector<boost::asio::ip::address, 4>;

    /**
     * @brief DNS 响应内存缓存；索引与 LRU 只允许在所属控制 executor 访问。
     * @details 连续存储加槽号 LRU 队列，命中路径不构造临时堆键。
     */
    class Cache
    {
    public:
        /** @brief 表示不存在 LRU 槽位的哨兵。 */
        static constexpr std::size_t NoSlot = std::numeric_limits<std::size_t>::max();

        /** @brief 缓存条目，连续存储并由唯一 LRU 槽索引。 */
        struct Entry
        {
            /** @brief 查询域名。 */
            std::string Domain;
            /** @brief DNS 查询类型。 */
            std::uint16_t QType{0};
            /** @brief 条目保存的地址列表。 */
            IpList Ips;
            /** @brief 条目的过期时刻。 */
            std::chrono::steady_clock::time_point Expire;
            /** @brief 条目的写入时刻。 */
            std::chrono::steady_clock::time_point Inserted;
            /** @brief 是否为负缓存条目。 */
            bool Failed{false};
            /** @brief 此槽是否已从索引移除。 */
            bool Dead{false};
            /** @brief LRU 链中的前一槽位。 */
            std::size_t Previous{NoSlot};
            /** @brief LRU 链中的后一槽位。 */
            std::size_t Next{NoSlot};
            /** @brief 此槽是否已链接到 LRU 链。 */
            bool Linked{false};
        };

        /**
         * @brief 使用指定容量和时长约束创建缓存。
         * @param Options 按值接收的缓存配置。
         */
        explicit Cache(CacheOptions Options);

        /**
         * @brief 查询并提升已命中的缓存条目。
         * @param Domain 查询域名。
         * @param QTypeValue DNS 查询类型。
         * @return 命中时返回地址表副本，负缓存命中返回空表；未命中时为空值。
         * @note 过期项按配置丢弃或继续返回；命中时提升 LRU 位置。
         */
        [[nodiscard]] auto Get(const std::string& Domain, std::uint16_t QTypeValue)
            -> std::optional<IpList>;

        /**
         * @brief 只读查询未过期缓存条目，不修改 LRU 链或驱逐表项。
         * @param Domain 借用的查询域名。
         * @param QTypeValue DNS 查询类型。
         * @return 命中返回地址表副本，负缓存命中返回空表；未命中或已过期丢弃时返回空值。
         * @note 可在共享锁下并发调用。
         */
        [[nodiscard]] auto Peek(std::string_view Domain, std::uint16_t QTypeValue) const
            -> std::optional<IpList>;

        /**
         * @brief 在独占锁下对未丢弃的命中条目执行一次轻量 LRU 提升。
         * @param Domain 借用的查询域名。
         * @param QTypeValue DNS 查询类型。
         * @note 仅更新已有条目的 LRU 位置，不分配内存也不驱逐表项。
         */
        auto Touch(std::string_view Domain, std::uint16_t QTypeValue) noexcept
            -> void;

        /**
         * @brief 按配置钳制 TTL 并写入结果。
         * @param Input 拥有域名和地址的写入值。
         * @note 正缓存的钳制后 TTL 不大于零时不写入。
         */
        auto Put(const PutInput& Input)
            -> void;

        /**
         * @brief 以配置的负缓存 TTL 写入失败结果。
         * @note 此路径不应用正缓存的 TTL 上下限。
         * @param Domain 查询域名。
         * @param QTypeValue DNS 查询类型。
         */
        auto PutNegative(const std::string& Domain, std::uint16_t QTypeValue)
            -> void;

        /**
         * @brief 驱逐全部过期条目。
         * @return 被驱逐的条目数。
         */
        [[nodiscard]] auto EvictExpired()
            -> std::size_t;

        /**
         * @brief 查询当前索引中的条目数。
         * @return 条目数；尚未清理的过期条目也计入其中。
         */
        [[nodiscard]] auto Size() const
            -> std::size_t;

        /** @brief 清空缓存并重置 LRU 与槽回收状态。 */
        auto Clear()
            -> void;

        /**
         * @brief 生成可由索引持有的缓存键。
         * @param Domain 查询域名。
         * @param QTypeValue DNS 查询类型。
         * @return 由域名和查询类型组成的字符串。
         */
        [[nodiscard]] static auto MakeKey(const std::string& Domain, std::uint16_t QTypeValue)
            -> std::string;

    private:
        /** @brief 缓存索引持有的拥有型键。 */
        struct CacheKey final
        {
            /** @brief 查询域名。 */
            std::string Domain;
            /** @brief DNS 查询类型。 */
            std::uint16_t QType{0};
        };

        /** @brief 查询时借用的零拷贝键视图。 */
        struct CacheKeyView final
        {
            /** @brief 借用的查询域名。 */
            std::string_view Domain;
            /** @brief DNS 查询类型。 */
            std::uint16_t QType{0};
        };

        /** @brief 支持透明视图查找的缓存键哈希。 */
        struct CacheKeyHash final
        {
            /** @brief 标记支持异构查找。 */
            using is_transparent = void;

            /**
             * @brief 计算拥有型缓存键的哈希。
             * @param Value 待计算的键。
             * @return 混合域名与查询类型后的哈希值。
             */
            [[nodiscard]] auto operator()(const CacheKey& Value) const noexcept
                -> std::size_t
            {
                return (*this)(CacheKeyView{Value.Domain, Value.QType});
            }

            /**
             * @brief 计算借用键视图的哈希。
             * @param Value 待计算的键视图。
             * @return 混合域名与查询类型后的哈希值。
             */
            [[nodiscard]] auto operator()(const CacheKeyView& Value) const noexcept
                -> std::size_t
            {
                const auto Hash = TransparentStringHash{}(Value.Domain);
                return Hash ^
                    (static_cast<std::size_t>(Value.QType) * 0x9e3779b97f4a7c15ULL + (Hash << 6U) +
                        (Hash >> 2U));
            }
        };

        /** @brief 支持透明视图查找的缓存键相等比较。 */
        struct CacheKeyEqual final
        {
            /** @brief 标记支持异构查找。 */
            using is_transparent = void;

            /**
             * @brief 比较两个拥有型缓存键。
             * @param Left 左侧键。
             * @param Right 右侧键。
             * @return 域名与查询类型均相同时返回 true。
             */
            [[nodiscard]] auto operator()(const CacheKey& Left, const CacheKey& Right) const noexcept
                -> bool
            {
                return Left.QType == Right.QType && Left.Domain == Right.Domain;
            }

            /**
             * @brief 比较键视图与拥有型缓存键。
             * @param Left 左侧借用视图。
             * @param Right 右侧拥有型键。
             * @return 域名与查询类型均相同时返回 true。
             */
            [[nodiscard]] auto operator()(const CacheKeyView& Left, const CacheKey& Right) const noexcept
                -> bool
            {
                return Left.QType == Right.QType && Left.Domain == Right.Domain;
            }

            /**
             * @brief 比较拥有型缓存键与键视图。
             * @param Left 左侧拥有型键。
             * @param Right 右侧借用视图。
             * @return 域名与查询类型均相同时返回 true。
             */
            [[nodiscard]] auto operator()(const CacheKey& Left, const CacheKeyView& Right) const noexcept
                -> bool
            {
                return Left.QType == Right.QType && Left.Domain == Right.Domain;
            }
        };

        /** @brief 将缓存键映射到存储槽位的扁平索引。 */
        using Index = boost::unordered_flat_map<CacheKey, std::size_t, CacheKeyHash, CacheKeyEqual>;

        /**
         * @brief 从 LRU 链移除指定槽位。
         * @param Slot 待移除的槽位。
         */
        auto Unlink(std::size_t Slot) noexcept
            -> void;

        /**
         * @brief 将指定槽位移至 LRU 链的最新位置。
         * @param Slot 待提升的槽位。
         */
        auto Promote(std::size_t Slot) noexcept
            -> void;

        /** @brief 驱逐 LRU 链中最旧的条目。 */
        auto EvictOldest()
            -> void;

        /**
         * @brief 从索引和 LRU 链移除条目并回收槽位。
         * @param EntryValue 待移除的索引迭代器。
         */
        auto Drop(Index::iterator EntryValue)
            -> void;

        /**
         * @brief 使用给定时长写入或替换缓存条目。
         * @param Input 待保存的结果。
         * @param Ttl 条目的存活时长。
         */
        auto Store(const PutInput& Input, std::chrono::seconds Ttl)
            -> void;

        /** @brief 创建缓存时提供的限制和策略。 */
        CacheOptions Options_;
        /** @brief 是否不限制缓存条数。 */
        bool Unlimited_;
        /** @brief 条目槽位的连续存储。 */
        std::vector<Entry> Slots_;
        /** @brief 缓存键到槽位的索引。 */
        Index Index_;
        /** @brief LRU 链中最旧的槽位。 */
        std::size_t Oldest_{NoSlot};
        /** @brief LRU 链中最新的槽位。 */
        std::size_t Newest_{NoSlot};
        /** @brief 可重新使用的槽位。 */
        std::vector<std::size_t> Free_;
        /** @brief 当前存活条目数。 */
        std::size_t LiveCount_{0};
    };
} // namespace Prism::Network::Dns
