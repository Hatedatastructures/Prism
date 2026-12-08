/**
 * @file ReplayFilter.hpp
 * @brief 两代轮转的分片 16 字节令牌防重放过滤器。
 * @details 按首字节分 16 个缓存行对齐分片，限定单分片容量。
 */
#pragma once

#include <boost/unordered/unordered_flat_set.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <span>
#include <utility>

namespace Prism::Crypto
{
    /**
     * @brief 线程安全的两代轮转 16 字节令牌防重放过滤器。
     * @details 仅持固定容量分片，按时间窗或容量上限轮转。
     */
    class ReplayFilter final
    {
    public:
        /** @brief 缓存行对齐分片数量。 */
        static constexpr std::size_t ShardCount{64U};
        /** @brief 单个分片当前代允许保存的最大令牌数。 */
        static constexpr std::size_t MaxPerShard{8192U};

        /**
         * @brief 检查令牌是否重放，未重放时记录到当前代集合。
         * @param Token 借用的 16 字节唯一令牌。
         * @param NowSec 当前 Unix 秒级时间戳。
         * @param WindowSec 轮转时间窗长度（秒）。
         * @return 首次见到该令牌并成功记录时返回 true；检测到重放时返回 false。
         */
        [[nodiscard]] auto CheckAndInsert(std::span<const std::uint8_t, 16> Token, const std::int64_t NowSec,
            const std::int64_t WindowSec)
            -> bool
        {
            std::array<std::uint8_t, 16> Key{};
            std::memcpy(Key.data(), Token.data(), Key.size());
            auto& Entry = Shards_[static_cast<std::size_t>(Key[0] & 0x3FU)];
            std::scoped_lock Lock(Entry.Mutex);
            if (ShouldRotateShard(Entry, NowSec, WindowSec))
            {
                Entry.Previous = std::move(Entry.Current);
                Entry.Current.clear();
                Entry.LastRotateSec = NowSec;
            }
            if (Entry.Previous.contains(Key))
            {
                return false;
            }
            return Entry.Current.insert(Key).second;
        }

    private:
        /** @brief 单个缓存行对齐的防重放分片。 */
        struct alignas(64) Shard final
        {
            /** @brief 保护当前和上一代令牌集合的互斥锁。 */
            std::mutex Mutex;
            /** @brief 当前时间窗内的已见令牌集合。 */
            boost::unordered_flat_set<std::array<std::uint8_t, 16>> Current;
            /** @brief 上一时间窗内的已见令牌集合。 */
            boost::unordered_flat_set<std::array<std::uint8_t, 16>> Previous;
            /** @brief 最近一次轮转的时间戳（秒）。 */
            std::int64_t LastRotateSec{0};
        };

        /**
         * @brief 判断分片是否需要按时间窗或容量上限轮转。
         * @param Entry 待检查的分片状态。
         * @param NowSec 当前 Unix 秒级时间戳。
         * @param WindowSec 轮转时间窗长度（秒）。
         * @return 达到容量上限或超过时间窗时返回 true。
         */
        [[nodiscard]] static auto ShouldRotateShard(const Shard& Entry, const std::int64_t NowSec,
            const std::int64_t WindowSec) noexcept
            -> bool
        {
            if (Entry.Current.size() >= MaxPerShard)
            {
                return true;
            }
            if (WindowSec <= 0)
            {
                return false;
            }
            return NowSec - Entry.LastRotateSec >= WindowSec;
        }

        /** @brief 按令牌首字节低四位索引的分片数组。 */
        std::array<Shard, ShardCount> Shards_{};
    };
} // namespace Prism::Crypto
