/**
 * @file ReplayFilter.hpp
 * @brief 两代轮转的分片 16 字节令牌防重放过滤器。
 * @details 64 个缓存行对齐分片，带密钥散列与满额拒绝。
 */
#pragma once

#include <boost/unordered/unordered_flat_set.hpp>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <random>
#include <span>
#include <utility>

namespace Prism::Crypto
{
    /**
     * @brief 线程安全的两代轮转 16 字节令牌防重放过滤器。
     * @details 仅按时间窗轮转，单分片满额时闭环拒绝。
     */
    class ReplayFilter final
    {
    public:
        /** @brief 缓存行对齐分片数量。 */
        static constexpr std::size_t ShardCount{64U};
        /** @brief 单分片当前代允许保存的默认最大令牌数。 */
        static constexpr std::size_t MaxPerShard{16384U};

        /**
         * @brief 构造并初始化随机分片哈希种子。
         * @param MaxPerShardLimit 单分片当前代容量上限；零时回退为默认值。
         */
        explicit ReplayFilter(const std::size_t MaxPerShardLimit = MaxPerShard) noexcept
            : MaxPerShard_(ResolveLimit(MaxPerShardLimit))
        {
            InitializeSeeds();
        }

        /**
         * @brief 检查令牌是否重放，未重放且分片未满时记录到当前代集合。
         * @param Token 借用的 16 字节唯一令牌。
         * @param NowSec 当前 Unix 秒级时间戳。
         * @param WindowSec 轮转时间窗长度（秒）。
         * @return 首次见到该令牌并成功记录时返回 true；重放或当前分片已满时返回 false。
         */
        [[nodiscard]] auto CheckAndInsert(std::span<const std::uint8_t, 16> Token, const std::int64_t NowSec,
            const std::int64_t WindowSec)
            -> bool
        {
            std::array<std::uint8_t, 16> Key{};
            std::memcpy(Key.data(), Token.data(), Key.size());
            auto& Entry = Shards_[ShardIndex(Key)];
            std::scoped_lock Lock(Entry.Mutex);
            RotateIfDue(Entry, NowSec, WindowSec);
            if (Entry.Previous.contains(Key) || Entry.Current.contains(Key))
            {
                return false;
            }
            if (Entry.Current.size() >= MaxPerShard_)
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
         * @brief 规范化单分片容量上限。
         * @param Limit 调用方提供的上限。
         * @return 非零时返回 Limit，否则返回 MaxPerShard。
         */
        [[nodiscard]] static constexpr auto ResolveLimit(const std::size_t Limit) noexcept
            -> std::size_t
        {
            if (Limit == 0U)
            {
                return MaxPerShard;
            }
            return Limit;
        }

        /** @brief 使用 CSPRNG 初始化启动期分片散列种子；失败时回退随机设备。 */
        auto InitializeSeeds() noexcept
            -> void
        {
            std::array<std::uint8_t, 16> Bytes{};
            if (RAND_bytes(Bytes.data(), static_cast<int>(Bytes.size())) != 1)
            {
                try
                {
                    std::random_device Device;
                    for (std::size_t Index = 0; Index < Bytes.size(); Index += 4U)
                    {
                        const auto Value = Device();
                        std::memcpy(Bytes.data() + Index, &Value, 4U);
                    }
                }
                catch (...)
                {
                    const auto Self = reinterpret_cast<std::uintptr_t>(this);
                    std::memcpy(Bytes.data(), &Self, (std::min)(sizeof(Self), std::size_t{8U}));
                }
            }
            std::memcpy(&Seed0_, Bytes.data(), sizeof(Seed0_));
            std::memcpy(&Seed1_, Bytes.data() + 8U, sizeof(Seed1_));
        }

        /**
         * @brief 以进程随机种子计算令牌对应的分片索引。
         * @param Key 16 字节令牌。
         * @return 范围在 `[0, ShardCount)` 的分片索引。
         */
        [[nodiscard]] auto ShardIndex(const std::array<std::uint8_t, 16>& Key) const noexcept
            -> std::size_t
        {
            std::uint64_t Low = 0;
            std::uint64_t High = 0;
            std::memcpy(&Low, Key.data(), sizeof(Low));
            std::memcpy(&High, Key.data() + 8U, sizeof(High));
            auto H0 = Low ^ Seed0_;
            auto H1 = High ^ Seed1_;
            H0 = (H0 ^ (H0 >> 30U)) * 0xBF58476D1CE4E5B9ULL;
            H1 = (H1 ^ (H1 >> 27U)) * 0x94D049BB133111EBULL;
            auto Mixed = H0 ^ H1;
            Mixed = (Mixed ^ (Mixed >> 31U)) * 0xD6E8FEB86659FD93ULL;
            return static_cast<std::size_t>((Mixed ^ (Mixed >> 32U)) & (ShardCount - 1U));
        }

        /**
         * @brief 按时间窗推进分片两代集合；绝不因容量满清除上一代历史。
         * @param[in,out] Entry 已加锁的分片状态。
         * @param NowSec 当前 Unix 秒级时间戳。
         * @param WindowSec 轮转时间窗长度（秒）。
         */
        static auto RotateIfDue(Shard& Entry, const std::int64_t NowSec,
            const std::int64_t WindowSec) noexcept
            -> void
        {
            if (WindowSec <= 0 || NowSec < Entry.LastRotateSec)
            {
                return;
            }
            const auto Elapsed = NowSec - Entry.LastRotateSec;
            if (Elapsed < WindowSec)
            {
                return;
            }
            const bool ExpiredBoth = Entry.LastRotateSec != 0 &&
                WindowSec <= (std::numeric_limits<std::int64_t>::max)() / 2 &&
                Elapsed >= WindowSec * 2;
            if (ExpiredBoth)
            {
                Entry.Previous.clear();
                Entry.Current.clear();
            }
            else
            {
                std::swap(Entry.Previous, Entry.Current);
                Entry.Current.clear();
            }
            Entry.LastRotateSec = NowSec;
        }

        /** @brief 单分片当前代令牌上限。 */
        std::size_t MaxPerShard_{MaxPerShard};
        /** @brief 启动期随机分片哈希种子低 64 位。 */
        std::uint64_t Seed0_{0U};
        /** @brief 启动期随机分片哈希种子高 64 位。 */
        std::uint64_t Seed1_{0U};
        /** @brief 64 个缓存行对齐的防重放分片数组。 */
        std::array<Shard, ShardCount> Shards_{};
    };
} // namespace Prism::Crypto
