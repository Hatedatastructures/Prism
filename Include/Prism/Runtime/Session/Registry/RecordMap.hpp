/**
 * @file RecordMap.hpp
 * @brief 会话记录的分片不可变快照。
 */
#pragma once

#include <Prism/Runtime/Session/Registry/SessInfo.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>

namespace Prism::Runtime::Detail
{
    /** @brief 关联会话信息与注册表条目。 */
    struct SessionRegistryRecord final
    {
        /** @brief 快照中的会话信息值。 */
        SessInfo Info;
        /** @brief 与其他快照共享的注册及退休状态。 */
        std::shared_ptr<SessionRegistryEntry> Entry;
    };

    /**
     * @brief 按身份分片保存会话记录；每次修改只复制受影响分片。
     * @details 条目退休位由共享 Entry 发布。
     * @note 读取持有一致的分片集合；遍历顺序不作为 API 契约。
     */
    class RecordMap final
    {
        /** @brief 会话记录的分片数量。 */
        static constexpr std::size_t ShardCount{64U};
        /** @brief 按会话标识索引的单个记录分片。 */
        using Shard = std::map<std::uint64_t, SessionRegistryRecord>;

    public:
        /** @brief 借用并遍历分片记录；遍历期间映射须存活且不得修改。 */
        class Iterator final
        {
        public:
            /**
             * @brief 借用当前位置的记录。
             * @return 当前键值对的只读引用；调用方须保持映射及对应分片有效且不被替换。
             * @note 不得解引用结束迭代器。
             */
            [[nodiscard]] auto operator*() const
                -> const Shard::value_type&
            {
                return *Position_;
            }

            /**
             * @brief 通过指针借用当前位置的记录。
             * @return 当前键值对的只读指针；调用方须保持映射及对应分片有效且不被替换。
             * @note 不得解引用结束迭代器。
             */
            [[nodiscard]] auto operator->() const
                -> const Shard::value_type*
            {
                return &*Position_;
            }

            /**
             * @brief 前进到下一条记录，跨过空分片；不得对结束迭代器调用。
             * @return 更新后的本迭代器引用；没有下一条记录时指向结束位置。
             */
            auto operator++()
                -> Iterator&;

            /**
             * @brief 比较两个记录迭代器的位置。
             * @param Other 待比较的迭代器。
             * @return 属于同一映射且位置相同时返回 true，否则返回 false。
             */
            [[nodiscard]] auto operator==(const Iterator& Other) const
                -> bool;

        private:
            friend class RecordMap;

            /**
             * @brief 创建借用映射及分片位置的迭代器。
             * @param Owner 被借用的映射，使用期间须存活且不得修改。
             * @param Index 当前分片下标；分片数表示结束位置。
             * @param Position 当前分片内的位置；结束位置不使用该值。
             */
            Iterator(const RecordMap* Owner, std::size_t Index,
                     Shard::const_iterator Position = {})
                : Owner_(Owner), Index_(Index), Position_(Position)
            {
            }

            /** @brief 被借用的记录映射。 */
            const RecordMap* Owner_;
            /** @brief 当前分片下标，等于分片数时表示结束。 */
            std::size_t Index_;
            /** @brief 当前分片内的位置；结束时不访问。 */
            Shard::const_iterator Position_;
        };

        /**
         * @brief 从首个非空分片开始遍历。
         * @return 首条记录的借用迭代器；映射为空时返回 end()。
         */
        [[nodiscard]] auto begin() const
            -> Iterator;

        /**
         * @brief 获取遍历结束位置。
         * @return 属于本映射的结束迭代器，不可解引用。
         */
        [[nodiscard]] auto end() const
            -> Iterator
        {
            return {this, ShardCount};
        }

        /**
         * @brief 按会话标识查找记录，包括尚未发布或已逻辑删除的记录。
         * @param Id 待查找的会话标识。
         * @return 找到时返回借用迭代器，否则返回 end()。
         */
        [[nodiscard]] auto Find(std::uint64_t Id) const
            -> Iterator;

        /**
         * @brief 检查映射是否包含指定标识，不筛选记录的发布或退休状态。
         * @param Id 待查找的会话标识。
         * @return 映射中存在记录时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Contains(std::uint64_t Id) const
            -> bool
        {
            return Find(Id) != end();
        }

        /**
         * @brief 检查所有分片是否均无记录。
         * @return 包括未发布和已逻辑删除记录在内均不存在时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool;

        /**
         * @brief 在尚未发布的副本上插入或替换记录；旧快照及其他分片保持不变。
         * @param Id 要写入的会话标识。
         * @param Value 按值接收并移入分片的记录；Entry 须非空，后续压实会解引用它。
         * @note 分片复制或插入的分配异常向调用方传播。
         */
        auto Set(std::uint64_t Id, SessionRegistryRecord Value)
            -> void;

        /**
         * @brief 在本副本中压实已逻辑删除且已收到退休回执的记录，不改变旧快照。
         * @note 所有记录的 Entry 须非空；分片复制的分配异常向调用方传播。
         */
        auto PruneRemoved()
            -> void;

        /**
         * @brief 只压实指定分片中已逻辑删除且已收到退休回执的记录。
         * @param Id 用于选择分片的会话标识；同分片的其他合格记录也会移除。
         * @note 该分片记录的 Entry 须非空；分片复制的分配异常向调用方传播。
         */
        auto PruneShard(std::uint64_t Id)
            -> void;

    private:
        /**
         * @brief 计算会话标识所属的分片。
         * @param Id 会话标识。
         * @return 标识对分片数取模所得的下标。
         */
        [[nodiscard]] static auto Index(std::uint64_t Id) noexcept
            -> std::size_t
        {
            return static_cast<std::size_t>(Id % ShardCount);
        }

        /** @brief 本映射共享的只读分片；空句柄表示该分片无记录。 */
        std::array<std::shared_ptr<const Shard>, ShardCount> Shards_{};
    };
} // namespace Prism::Runtime::Detail
