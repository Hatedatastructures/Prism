/**
 * @file ConnPool.hpp
 * @brief 按服务器复用空闲 DNS 传输的有界连接池。
 */

#pragma once

#include "Transport.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Network::Dns
{

    /**
     * @struct ConnPoolOptions
     * @brief 连接池的闲置数量和存活时间预算。
     */
    struct ConnPoolOptions
    {
        /** @brief 每服务器最大闲置连接数（0 = 禁用池）。 */
        std::size_t MaxPerServer{4};
        /** @brief 全池闲置连接总数上限。 */
        std::size_t MaxTotal{64};
        /** @brief 空闲连接存活时长。 */
        std::chrono::milliseconds IdleTtl{30000};
    };

    /**
     * @class ConnPool
     * @brief 按键保存空闲连接的泛型连接池。
     * @tparam Link 满足 PoolableTransport 的传输类型。
     * @details 调用方须串行访问本池。
     * @note 本池不启动 I/O；淘汰或析构时只释放共享 owner，不主动关闭、取消或半关闭连接。
     *       底层资源在最后一个 Link owner 释放后按具体 Link 的析构契约退出。
     */
    template <PoolableTransport Link>
    class ConnPool
    {
    public:
        /** @brief 从池中取出的连接及来源标记。 */
        struct Lease
        {
            /** @brief 取得的连接；未命中时为空。 */
            std::shared_ptr<Link> Conn;
            /** @brief 是否从池中取得连接。 */
            bool FromPool{false};
        };

        /**
         * @brief 构造连接池
         * @param options 每键上限、全池总量上限与闲置存活时长
         */
        explicit ConnPool(const ConnPoolOptions options = {}) : Options_(options)
        {
        }

        /**
         * @brief 按后进先出顺序取得一条空闲连接。
         * @param Key 桶键，例如 "host|port"。
         * @return 命中时转交共享连接 owner；没有未过期连接时返回空租约。
         * @note 只检查闲置时间，不证明对端仍可用；过期项只释放本池持有的 owner。
         */
        [[nodiscard]] auto Acquire(const std::string& Key)
            -> Lease
        {
            const auto It = Buckets_.find(Key);
            if (It == Buckets_.end())
            {
                return {};
            }
            auto& Idle = It->second;
            while (!Idle.empty())
            {
                auto EntryValue = std::move(Idle.back());
                Idle.pop_back();
                --TotalIdle_;
                if (std::chrono::steady_clock::now() - EntryValue.Since < Options_.IdleTtl)
                {
                    return {std::move(EntryValue.Conn), true};
                }
                // 过期时释放本池持有的连接 owner。
            }
            Buckets_.erase(It);
            return {};
        }

        /**
         * @brief 尝试归还仍打开的连接。
         * @param Key 归还到的桶键。
         * @param Connection 按值接收的连接 owner；空值、已关闭或超过预算时不入池。
         * @note 拒绝入池只释放本次持有的共享 owner；调用方负责判断交换是否成功。
         */
        void Release(const std::string& Key, std::shared_ptr<Link> Connection)
        {
            if (!Connection || !Connection->IsOpen() || Options_.MaxPerServer == 0 ||
                TotalIdle_ >= Options_.MaxTotal)
            {
                return;
            }
            auto It = Buckets_.find(Key);
            if (It == Buckets_.end())
            {
                It = Buckets_.emplace(Key, std::vector<IdleEntry>{}).first;
            }
            auto& Idle = It->second;
            if (Idle.size() >= Options_.MaxPerServer)
            {
                return;
            }
            Idle.push_back({std::move(Connection), std::chrono::steady_clock::now()});
            ++TotalIdle_;
        }

        /**
         * @brief 读取全部桶的闲置连接数量。
         * @return 当前闲置连接数，包括尚未清理的过期项。
         */
        [[nodiscard]] auto IdleCount() const
            -> std::size_t
        {
            return TotalIdle_;
        }

        /**
         * @brief 全池闲置连接总量上限
         * @return 构造时冻结的 MaxTotal
         */
        [[nodiscard]] auto Capacity() const
            -> std::size_t
        {
            return Options_.MaxTotal;
        }

        /**
         * @brief 清理全部过期闲置连接（供维护循环周期调用）
         * @return 清理数量
         */
        auto ClearExpired()
            -> std::size_t
        {
            const auto Now = std::chrono::steady_clock::now();
            std::size_t Evicted = 0;
            for (auto It = Buckets_.begin(); It != Buckets_.end();)
            {
                auto& Idle = It->second;
                const auto Before = Idle.size();
                const auto Keep = std::remove_if(Idle.begin(), Idle.end(), [&](const IdleEntry& EntryValue)
                                                 { return IsExpired(EntryValue, Now); });
                Idle.erase(Keep, Idle.end());
                const auto Removed = Before - Idle.size();
                Evicted += Removed;
                TotalIdle_ -= Removed;
                if (Idle.empty())
                {
                    It = Buckets_.erase(It);
                }
                else
                {
                    ++It;
                }
            }
            return Evicted;
        }

    private:
        /** @brief 保存空闲连接及其归还时刻。 */
        struct IdleEntry
        {
            /** @brief 池中空闲连接的共享 owner。 */
            std::shared_ptr<Link> Conn;
            /** @brief 归还时刻（闲置计时起点）。 */
            std::chrono::steady_clock::time_point Since;
        };

        /**
         * @brief 判断空闲条目是否已达到存活时长。
         * @param EntryValue 要检查的空闲连接及归还时刻。
         * @param Now 使用同一单调时钟取得的当前时刻。
         * @return 闲置时长达到或超过上限时为 true，否则为 false。
         */
        [[nodiscard]] auto IsExpired(const IdleEntry& EntryValue,
                                     const std::chrono::steady_clock::time_point Now) const
            -> bool
        {
            return Now - EntryValue.Since >= Options_.IdleTtl;
        }

        /** @brief 连接池的数量和闲置时长预算。 */
        ConnPoolOptions Options_;
        /** @brief 按服务器键保存的空闲连接桶。 */
        std::unordered_map<std::string, std::vector<IdleEntry>> Buckets_;
        /** @brief 全池闲置连接总量（预算计数）。 */
        std::size_t TotalIdle_{0};
    };

} // namespace Prism::Network::Dns
