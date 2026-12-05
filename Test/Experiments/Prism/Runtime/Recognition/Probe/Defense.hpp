/**
 * @file Defense.hpp
 * @brief 提供实验性的来源地址失败记录与挑战判断。
 * @details 追踪器访问须由调用方串行化。
 */

#pragma once

#include <Prism/Foundation/Memory/Container.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <unordered_map>

namespace Prism::Experiments::Recognition
{

    /** @brief 保存 IPv4 或 IPv6 地址字节的查找键。 */
    struct AddressHash
    {
        /** @brief 地址字节；IPv4 占前四字节，其余字节为零。 */
        std::array<std::byte, 16> Bytes{};

        /**
         * @brief 比较两个地址键的全部字节。
         * @param 1 待比较的另一个地址键。
         * @return 十六字节完全相同时返回 true，否则返回 false。
         */
        [[nodiscard]] auto operator==(const AddressHash&) const noexcept
            -> bool = default;

        /**
         * @brief 将 IPv4 数值按高位到低位写入地址键。
         * @param Ip IPv4 地址数值。
         * @return 前四字节为地址、其余字节为零的键。
         */
        [[nodiscard]] static auto FromV4(std::uint32_t Ip) noexcept
            -> AddressHash;

        /**
         * @brief 复制完整的 IPv6 地址字节。
         * @param addr 十六字节的 IPv6 地址。
         * @return 包含地址副本的键。
         */
        [[nodiscard]] static auto FromV6(std::span<const std::byte, 16> addr) noexcept
            -> AddressHash;

        /**
         * @brief 根据地址类型和字节构造地址键。
         * @param is_v6 为 true 时读取 IPv6 地址，否则读取 IPv4 地址。
         * @param AddrBytes 地址字节；长度足够时须指向有效缓冲。
         * @param addr_len 地址缓冲的字节数。
         * @return 缓冲长度足够时返回地址键，否则返回全零键。
         */
        [[nodiscard]] static auto FromEndpoint(bool is_v6, std::uint8_t* AddrBytes,
                                               std::size_t addr_len) noexcept
            -> AddressHash;
    };

    /** @brief 为地址键计算哈希值。 */
    struct AddressHasher
    {
        /**
         * @brief 按地址键的全部字节计算哈希值。
         * @param key 待计算的地址键。
         * @return 地址键的哈希值。
         */
        [[nodiscard]] auto operator()(const AddressHash& key) const noexcept
            -> std::size_t;
    };

    /** @brief 保存某来源最近的失败记录。 */
    struct ProbeRecord
    {
        /** @brief 最近一次记录失败的时间。 */
        std::chrono::steady_clock::time_point timestamp;
        /** @brief 累计失败次数，上限为 uint16_t 最大值。 */
        std::uint16_t FailCount{0};
        /** @brief 最近一次失败的探测层级。 */
        std::uint16_t tier{0};
    };

    /** @brief 实验探测防御配置。 */
    struct ProbeDefenseConfig
    {
        /** @brief 挑战超时毫秒数；追踪器本身不使用此值。 */
        std::uint32_t ChallengeTimeoutMs{3000};
        /** @brief 自最近一次失败起的记录保留秒数。 */
        std::uint32_t TrackWindowSec{300};
        /** @brief 触发挑战判断的失败次数；零表示禁用判断。 */
        std::uint32_t FailThreshold{2};
        /** @brief 最多保留的来源地址记录数。 */
        std::uint32_t MaxRecords{100000};
    };

    /**
     * @brief 记录来源失败次数并按阈值判断是否应挑战。
     * @details 共享访问须由调用方串行化。
     */
    class ProbeDefenseTracker
    {
    public:
        /** @brief 追踪器使用的 steady clock 类型。 */
        using Clock = std::chrono::steady_clock;

        /** @brief 返回当前时间的无参可替换函数类型。 */
        using NowFn = Clock::time_point (*)();

        /**
         * @brief 获取 steady clock 的当前时间。
         * @return 当前 steady clock 时间点。
         */
        [[nodiscard]] static auto DefaultNow() noexcept
            -> Clock::time_point
        {
            return Clock::now();
        }

        /**
         * @brief 使用配置和时间源创建追踪器。
         * @param ConfigValue 窗口、阈值和记录容量配置。
         * @param Now 返回当前时间的函数；为空时使用 DefaultNow。
         */
        explicit ProbeDefenseTracker(ProbeDefenseConfig ConfigValue = {}, NowFn Now = &DefaultNow) noexcept
            : WindowSec_(ConfigValue.TrackWindowSec), Threshold_(ConfigValue.FailThreshold),
              MaxRecords_(ConfigValue.MaxRecords), Now_(Now)
        {
            if (Now_ == nullptr)
            {
                Now_ = &DefaultNow;
            }
        }

        /**
         * @brief 记录一次探测失败并更新来源记录。
         * @param src 来源地址键。
         * @param tier 本次失败的探测层级。
         * @details 容量为零时不记录。
         */
        auto Record(const AddressHash& src, std::uint16_t tier)
            -> void;

        /**
         * @brief 清理过期记录后查询来源的失败次数。
         * @param src 来源地址键。
         * @return 记录的失败次数；没有有效记录时返回零。
         */
        [[nodiscard]] auto FailCount(const AddressHash& src) const noexcept
            -> std::uint16_t;

        /**
         * @brief 根据失败次数判断是否应挑战。
         * @param src 来源地址键。
         * @return 阈值非零且失败次数达到阈值时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ShouldChallenge(const AddressHash& src) const noexcept
            -> bool;

        /**
         * @brief 删除指定来源的失败记录。
         * @param src 来源地址键。
         */
        auto Reset(const AddressHash& src)
            -> void;

        /**
         * @brief 清除过期记录，容量超限时淘汰最旧记录。
         */
        auto Expire() const
            -> void;

    private:
        /** @brief 失败记录的保留窗口秒数。 */
        std::uint32_t WindowSec_;

        /** @brief 触发挑战所需的失败次数。 */
        std::uint32_t Threshold_;

        /** @brief 来源记录的最大容量。 */
        std::uint32_t MaxRecords_;

        /** @brief 追踪器使用的当前时间函数。 */
        NowFn Now_;

        /** @brief 按来源地址保存最近失败记录。 */
        mutable std::unordered_map<AddressHash, ProbeRecord, AddressHasher> Records_;
    };

    inline auto AddressHash::FromV4(std::uint32_t Ip) noexcept
        -> AddressHash
    {
        AddressHash H{};
        // IPv4 地址写入前 4 字节(大端序)
        H.Bytes[0] = static_cast<std::byte>((Ip >> 24) & 0xFF);
        H.Bytes[1] = static_cast<std::byte>((Ip >> 16) & 0xFF);
        H.Bytes[2] = static_cast<std::byte>((Ip >> 8) & 0xFF);
        H.Bytes[3] = static_cast<std::byte>(Ip & 0xFF);
        return H;
    }

    inline auto AddressHash::FromV6(std::span<const std::byte, 16> addr) noexcept
        -> AddressHash
    {
        AddressHash H{};
        std::memcpy(H.Bytes.data(), addr.data(), 16);
        return H;
    }

    inline auto AddressHash::FromEndpoint(bool is_v6, std::uint8_t* AddrBytes, std::size_t addr_len) noexcept
        -> AddressHash
    {
        if (is_v6 && addr_len >= 16)
        {
            AddressHash H{};
            std::memcpy(H.Bytes.data(), AddrBytes, 16);
            return H;
        }
        if (!is_v6 && addr_len >= 4)
        {
            std::uint32_t Ip = (static_cast<std::uint32_t>(AddrBytes[0]) << 24) |
                (static_cast<std::uint32_t>(AddrBytes[1]) << 16) |
                (static_cast<std::uint32_t>(AddrBytes[2]) << 8) | static_cast<std::uint32_t>(AddrBytes[3]);
            return FromV4(Ip);
        }
        return {};
    }

    inline auto AddressHasher::operator()(const AddressHash& key) const noexcept
        -> std::size_t
    {
        // FNV-1a Hash,简单高效
        std::size_t H = 14695981039346656037ULL;
        for (auto b : key.Bytes)
        {
            H ^= static_cast<std::size_t>(b);
            H *= 1099511628211ULL;
        }
        return H;
    }

    inline auto ProbeDefenseTracker::Record(const AddressHash& src, std::uint16_t tier)
        -> void
    {
        if (MaxRecords_ == 0)
        {
            return;
        }

        const auto Now = Now_();
        Expire();
        auto It = Records_.find(src);
        if (It == Records_.end())
        {
            if (Records_.size() >= MaxRecords_)
            {
                Expire();
                if (Records_.size() >= MaxRecords_)
                {
                    auto Oldest = Records_.begin();
                    for (auto Candidate = Records_.begin(); Candidate != Records_.end(); ++Candidate)
                    {
                        if (Candidate->second.timestamp < Oldest->second.timestamp)
                        {
                            Oldest = Candidate;
                        }
                    }
                    Records_.erase(Oldest);
                }
            }
            Records_.emplace(src, ProbeRecord{Now, 1, tier});
        }
        else
        {
            const auto Window = std::chrono::seconds(WindowSec_);
            if (Now - It->second.timestamp > Window)
            {
                It->second.FailCount = 1;
            }
            else if (It->second.FailCount < std::numeric_limits<std::uint16_t>::max())
            {
                ++It->second.FailCount;
            }
            It->second.timestamp = Now;
            It->second.tier = tier;
        }
    }

    inline auto ProbeDefenseTracker::FailCount(const AddressHash& src) const noexcept
        -> std::uint16_t
    {
        Expire();
        auto It = Records_.find(src);
        if (It == Records_.end())
        {
            return 0;
        }
        return It->second.FailCount;
    }

    inline auto ProbeDefenseTracker::ShouldChallenge(const AddressHash& src) const noexcept
        -> bool
    {
        if (Threshold_ == 0)
        {
            return false;
        }
        return FailCount(src) >= Threshold_;
    }

    inline auto ProbeDefenseTracker::Reset(const AddressHash& src)
        -> void
    {
        Records_.erase(src);
    }

    inline auto ProbeDefenseTracker::Expire() const
        -> void
    {
        const auto Now = Now_();
        const auto Window = std::chrono::seconds(WindowSec_);

        // 清除过期记录
        for (auto It = Records_.begin(); It != Records_.end();)
        {
            if (Now - It->second.timestamp > Window)
            {
                It = Records_.erase(It);
            }
            else
            {
                ++It;
            }
        }

        // 如果仍超限,淘汰最旧记录
        while (Records_.size() > MaxRecords_)
        {
            auto Oldest = Records_.begin();
            for (auto It = Records_.begin(); It != Records_.end(); ++It)
            {
                if (It->second.timestamp < Oldest->second.timestamp)
                {
                    Oldest = It;
                }
            }
            Records_.erase(Oldest);
        }
    }

} // namespace Prism::Experiments::Recognition
