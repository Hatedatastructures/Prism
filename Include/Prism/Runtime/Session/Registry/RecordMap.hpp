/** @file RecordMap.hpp @brief 会话记录的分片不可变快照。 */
#pragma once

#include <Prism/Runtime/Session/Registry/Model.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>

namespace Prism::Runtime::Detail
{
    struct SessionRegistryRecord final
    {
        SessionInfo Info;
        std::shared_ptr<SessionRegistryEntry> Entry;
    };

    /** @brief 按身份分片共享只读表；每次修改只复制受影响分片。
     * @details 整体仍以单个原子 shared_ptr 发布，因此一次读取持有一致的分片集合；
     *          条目退休位仍由共享 Entry 发布。遍历顺序不作为 API 契约。 */
    class SessionRegistryRecordMap final
    {
        static constexpr std::size_t ShardCount{64U};
        using Shard = std::map<std::uint64_t, SessionRegistryRecord>;

    public:
        class Iterator final
        {
        public:
            [[nodiscard]] auto operator*() const -> const Shard::value_type&
            {
                return *Position_;
            }
            [[nodiscard]] auto operator->() const -> const Shard::value_type*
            {
                return &*Position_;
            }
            auto operator++() -> Iterator&;
            [[nodiscard]] auto operator==(const Iterator& Other) const -> bool;

        private:
            friend class SessionRegistryRecordMap;
            Iterator(const SessionRegistryRecordMap* Owner, std::size_t Index,
                Shard::const_iterator Position = {})
                : Owner_(Owner), Index_(Index), Position_(Position)
            {
            }
            const SessionRegistryRecordMap* Owner_;
            std::size_t Index_;
            Shard::const_iterator Position_;
        };

        [[nodiscard]] auto begin() const -> Iterator;
        [[nodiscard]] auto end() const -> Iterator
        {
            return {this, ShardCount};
        }
        [[nodiscard]] auto Find(std::uint64_t Id) const -> Iterator;
        [[nodiscard]] auto Contains(std::uint64_t Id) const -> bool
        {
            return Find(Id) != end();
        }
        [[nodiscard]] auto Empty() const noexcept -> bool;

        /** @brief 在尚未发布的副本上替换记录；旧快照及其他分片保持不变。 */
        auto Set(std::uint64_t Id, SessionRegistryRecord Value) -> void;
        /** @brief 只复制包含退休记录的分片，返回后不改变旧快照。 */
        auto PruneRemoved() -> void;
        /** @brief 只压实指定身份所在分片，供退休回执后及时释放记录。 */
        auto PruneShard(std::uint64_t Id) -> void;

    private:
        [[nodiscard]] static auto Index(std::uint64_t Id) noexcept -> std::size_t
        {
            return static_cast<std::size_t>(Id % ShardCount);
        }

        std::array<std::shared_ptr<const Shard>, ShardCount> Shards_{};
    };
} // namespace Prism::Runtime::Detail
