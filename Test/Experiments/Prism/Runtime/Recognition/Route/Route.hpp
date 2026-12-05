/**
 * @file Route.hpp
 * @brief 提供按 SNI 域名查询的实验路由表。
 * @details 支持精确匹配和单标签通配匹配。
 */

#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <string_view>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Contract/Ingress/Protocol.hpp>

namespace Prism::Recognition::Experiment
{

    /** @brief 保存 SNI 路由的方案及内层协议。 */
    struct RouteEntry
    {
        /** @brief 外层伪装方案名。 */
        std::string Scheme;
        /** @brief 伪装方案包装后的内层协议。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 未命中方案时是否允许显式回退。 */
        bool AllowFallback{false};
    };

    /** @brief 添加路由时指定的内层协议和回退选项。 */
    struct RouteOptions
    {
        /** @brief 伪装方案包装后的内层协议。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 未命中方案时是否允许显式回退。 */
        bool AllowFallback{false};
    };

    /**
     * @brief 以快照保存 SNI 精确路由、通配路由和默认路由。
     * @details 未匹配时使用显式默认路由。
     */
    class SniRouteTable
    {
    public:
        /**
         * @brief 添加使用默认选项的路由。
         * @param Domain 域名，支持 *. 前缀通配。
         * @param Scheme 伪装方案名。
         */
        auto Add(std::string_view Domain, std::string_view Scheme)
            -> void
        {
            Add(Domain, Scheme, RouteOptions{});
        }

        /**
         * @brief 添加指定内层协议的路由。
         * @param Domain 域名，支持 *. 前缀通配。
         * @param Scheme 伪装方案名。
         * @param Protocol 伪装方案包装后的内层协议。
         * @details 此重载默认不允许显式回退。
         */
        auto Add(std::string_view Domain, std::string_view Scheme, Prism::Contract::ProtocolType Protocol)
            -> void
        {
            Add(Domain, Scheme, RouteOptions{Protocol, false});
        }

        /**
         * @brief 添加或替换带选项的路由。
         * @param Domain 域名，支持 *. 前缀通配；规范化后为空时不添加。
         * @param Scheme 伪装方案名。
         * @param Options 内层协议和回退选项。
         */
        auto Add(std::string_view Domain, std::string_view Scheme, RouteOptions Options)
            -> void
        {
            const auto NormalizedDomain = Normalize(Domain);
            if (NormalizedDomain.empty())
            {
                return;
            }
            const RouteEntry Entry{Normalize(Scheme), Options.Protocol, Options.AllowFallback};
            auto Update = [Entry,
                           NormalizedDomain = std::string(NormalizedDomain)](RouteSnapshot& Snapshot) -> void
            { ApplyDomain(Snapshot, NormalizedDomain, Entry); };
            UpdateSnapshot(std::move(Update));
        }

        /**
         * @brief 查询 SNI 对应的方案名。
         * @param Sni SNI 域名。
         * @return 匹配条目的方案名；无匹配和默认路由时为空字符串。
         * @details 先精确匹配，再选择最长的单标签通配项。
         */
        [[nodiscard]] auto Lookup(std::string_view Sni) const
            -> std::string
        {
            const auto Entry = LookupValue(Sni);
            if (Entry)
            {
                return Entry->Scheme;
            }
            return {};
        }

        /**
         * @brief 设置显式默认路由。
         * @param Scheme 伪装方案名。
         * @param Protocol 伪装方案包装后的内层协议。
         * @param AllowFallback 是否允许显式回退。
         */
        auto SetDefault(std::string_view Scheme,
                        Prism::Contract::ProtocolType Protocol = Prism::Contract::ProtocolType::Unknown,
                        bool AllowFallback = false)
            -> void
        {
            const RouteEntry Entry{Normalize(Scheme), Protocol, AllowFallback};
            auto Update = [Entry](RouteSnapshot& Snapshot) -> void { Snapshot.Default = Entry; };
            UpdateSnapshot(std::move(Update));
        }

        /** @brief 清除显式默认路由。 */
        auto ClearDefault() noexcept
            -> void
        {
            auto Update = [](RouteSnapshot& Snapshot) -> void { Snapshot.Default.reset(); };
            UpdateSnapshot(std::move(Update));
        }

        /**
         * @brief 按值查询 SNI 路由。
         * @param Sni SNI 域名。
         * @return 匹配条目的副本；未命中且无默认路由时为空。
         * @details 返回副本不依赖快照生存期。
         */
        [[nodiscard]] auto LookupValue(std::string_view Sni) const
            -> std::optional<RouteEntry>
        {
            const auto Snapshot = Snapshot_.load(std::memory_order_acquire);
            const auto Normalized = Normalize(Sni);
            const auto* Entry = FindEntry(*Snapshot, Normalized);
            if (Entry)
            {
                return *Entry;
            }
            return std::nullopt;
        }

        /**
         * @brief 查询完整 SNI 路由。
         * @param Sni SNI 域名。
         * @return 匹配条目的副本；未命中且无默认路由时为空。
         */
        [[nodiscard]] auto LookupEntry(std::string_view Sni) const
            -> std::optional<RouteEntry>
        {
            return LookupValue(Sni);
        }

        /**
         * @brief 查询精确路由和通配路由的总数。
         * @return 两类路由的条目数，不包含默认路由。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            const auto Snapshot = Snapshot_.load(std::memory_order_acquire);
            return Snapshot->Exact.size() + Snapshot->Wildcards.size();
        }

        /** @brief 清除精确路由、通配路由和默认路由。 */
        auto Clear()
            -> void
        {
            Snapshot_.store(std::make_shared<const RouteSnapshot>(), std::memory_order_release);
        }

    private:
        /** @brief 保存同一版本的精确路由、通配路由和默认路由。 */
        struct RouteSnapshot
        {
            /** @brief 按完整域名保存的路由。 */
            std::unordered_map<std::string, RouteEntry> Exact;
            /** @brief 按通配后缀保存的路由。 */
            std::unordered_map<std::string, RouteEntry> Wildcards;
            /** @brief 未匹配域名时使用的默认路由。 */
            std::optional<RouteEntry> Default;
        };

        /**
         * @brief 在快照中添加或替换规范化域名的路由。
         * @param[in,out] Snapshot 待修改的路由快照。
         * @param NormalizedDomain 规范化后的域名或通配域名。
         * @param Entry 待保存的路由条目。
         */
        static auto ApplyDomain(RouteSnapshot& Snapshot, const std::string& NormalizedDomain,
                                const RouteEntry& Entry)
            -> void
        {
            if (NormalizedDomain.size() > 2 && NormalizedDomain[0] == '*' && NormalizedDomain[1] == '.')
            {
                Snapshot.Wildcards[NormalizedDomain.substr(1)] = Entry;
            }
            else
            {
                Snapshot.Exact[NormalizedDomain] = Entry;
            }
        }

        /**
         * @brief 复制当前快照、应用修改并发布新版本。
         * @tparam Mutator 修改快照的可调用类型。
         * @param Mutate 接收待修改快照的可调用对象。
         * @details 并发竞争时可能重复调用 Mutate。
         */
        template <typename Mutator>
        auto UpdateSnapshot(Mutator&& Mutate)
            -> void
        {
            auto Current = Snapshot_.load(std::memory_order_acquire);
            while (true)
            {
                auto Next = std::make_shared<RouteSnapshot>(*Current);
                Mutate(*Next);
                std::shared_ptr<const RouteSnapshot> Published(std::move(Next));
                if (Snapshot_.compare_exchange_weak(Current, Published, std::memory_order_acq_rel,
                                                    std::memory_order_acquire))
                {
                    return;
                }
            }
        }

        /**
         * @brief 在快照中查找规范化域名的路由。
         * @param Snapshot 保存路由的快照。
         * @param Normalized 规范化后的域名。
         * @return 指向匹配条目的借用指针；无匹配和默认路由时为空。
         * @note 返回指针仅在快照有效且对应条目未修改时有效。
         */
        [[nodiscard]] static auto FindEntry(const RouteSnapshot& Snapshot, std::string_view Normalized)
            -> const RouteEntry*
        {
            if (const auto It = Snapshot.Exact.find(std::string(Normalized)); It != Snapshot.Exact.end())
            {
                return &It->second;
            }

            // 通配只允许一个非空标签；首个点后的后缀索引使查询保持 O(1)。
            const auto Dot = Normalized.find('.');
            if (Dot > 0 && Dot != std::string_view::npos)
            {
                if (const auto It = Snapshot.Wildcards.find(std::string(Normalized.substr(Dot)));
                    It != Snapshot.Wildcards.end())
                {
                    return &It->second;
                }
            }
            if (Snapshot.Default)
            {
                return &*Snapshot.Default;
            }
            return nullptr;
        }

        /**
         * @brief 将 ASCII 大写字母转为小写并移除末尾的点。
         * @param Domain 待规范化的文本。
         * @return 规范化后的文本副本。
         */
        [[nodiscard]] static auto Normalize(std::string_view Domain)
            -> std::string
        {
            std::string Result;
            Result.reserve(Domain.size());
            for (const auto Character : Domain)
            {
                const auto Byte = static_cast<unsigned char>(Character);
                auto NormalizedByte = Byte;
                if (Byte >= 'A' && Byte <= 'Z')
                {
                    NormalizedByte = static_cast<unsigned char>(Byte + ('a' - 'A'));
                }
                Result.push_back(static_cast<char>(NormalizedByte));
            }
            while (!Result.empty() && Result.back() == '.')
            {
                Result.pop_back();
            }
            return Result;
        }

        /** @brief 已发布的不可变路由快照。 */
        std::atomic<std::shared_ptr<const RouteSnapshot>> Snapshot_{std::make_shared<const RouteSnapshot>()};
    };

} // namespace Prism::Recognition::Experiment
