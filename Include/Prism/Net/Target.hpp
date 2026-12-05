/** @file Target.hpp @brief 唯一正式网络目标：拥有型主机、数值端口及路由意图。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Host.hpp>

#include <cstdint>
#include <expected>
#include <string_view>

namespace Prism::Network
{
    /** @brief 网络目标的路由意图。 */
    enum class RouteKind
    {
        /** @brief 反向路由。 */
        Reverse,
        /** @brief 正向路由。 */
        Forward,
    };

    /**
     * @brief 完整拥有地址，无 allocator、executor、取消或关闭责任。
     * @details 默认空主机和零端口表示无目标。
     * @note 实际 TCP/UDP 出站入口验证主机非空和端口非零。
     */
    struct Target final
    {
        /** @brief 按值持有的主机。 */
        Prism::Network::Host Host;
        /** @brief 目标端口；零表示尚未指定。 */
        std::uint16_t Port{0};
        /** @brief 目标的路由意图。 */
        RouteKind Route{RouteKind::Reverse};

        /**
         * @brief 比较两个网络目标。
         * @param 1 待比较的目标。
         * @return 主机、端口和路由意图均相同时返回 true，否则返回 false。
         */
        auto operator==(const Target&) const
            -> bool = default;
    };

    /**
     * @brief 将十进制文本转换为网络端口。
     * @param Text 待解析的端口文本。
     * @return 成功返回 1 至 65535 的端口；空、零、溢出或含多余字符时返回参数错误。
     */
    [[nodiscard]] auto ParsePort(std::string_view Text) noexcept
        -> std::expected<std::uint16_t, Prism::Fault::Failure>;
} // namespace Prism::Network
