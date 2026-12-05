/**
 * @file Route.hpp
 * @brief 提供实验用的反向映射和默认出站路由。
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace Prism::Experiments::Routing
{

    /** @brief 表示路由目标的主机和端口。 */
    struct Endpoint
    {
        /** @brief 目标 IP 地址或域名。 */
        std::string Host;
        /** @brief 目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 保存按域名匹配的反向端点和默认正向端点。 */
    class RouteTable
    {
    public:
        /**
         * @brief 添加或替换域名对应的反向路由。
         * @param Host 域名键。
         * @param EndpointValue 对应该域名的目标端点。
         */
        auto AddReverse(std::string_view Host, Endpoint EndpointValue)
            -> void
        {
            Reverse_[std::string(Host)] = std::move(EndpointValue);
        }

        /**
         * @brief 设置默认正向端点。
         * @param EndpointValue 默认端点；空值清除默认端点。
         */
        auto SetPositive(std::optional<Endpoint> EndpointValue)
            -> void
        {
            Positive_ = std::move(EndpointValue);
        }

        /**
         * @brief 查询域名对应的路由端点。
         * @param Host 目标域名。
         * @return 反向端点或默认正向端点的副本；均不存在时为空。
         * @details 优先查找反向映射。
         */
        [[nodiscard]] auto Lookup(std::string_view Host) const
            -> std::optional<Endpoint>
        {
            if (const auto It = Reverse_.find(std::string(Host)); It != Reverse_.end())
            {
                return It->second;
            }
            return Positive_;
        }

        /**
         * @brief 查询域名是否命中反向映射。
         * @param Host 目标域名。
         * @return 命中时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsReverse(std::string_view Host) const
            -> bool
        {
            return Reverse_.contains(std::string(Host));
        }

        /**
         * @brief 查询反向路由数量。
         * @return 反向路由条目数，不包含默认正向端点。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Reverse_.size();
        }

        /** @brief 清除全部反向路由及默认正向端点。 */
        auto Clear()
            -> void
        {
            Reverse_.clear();
            Positive_.reset();
        }

    private:
        /** @brief 按域名保存的反向端点。 */
        std::unordered_map<std::string, Endpoint> Reverse_;
        /** @brief 未命中反向路由时使用的默认端点。 */
        std::optional<Endpoint> Positive_;
    };

} // namespace Prism::Experiments::Routing
