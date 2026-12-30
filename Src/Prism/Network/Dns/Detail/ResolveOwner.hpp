/**
 * @file ResolveOwner.hpp
 * @brief DNS Resolver 门面到私有状态 owner 的窄调用契约。
 */
#pragma once

#include <Prism/Network/Dns/Config.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Network::Dns::Detail
{
    class ResolverState;

    /**
     * @brief 创建 DNS 解析状态。
     * @param Executor 按值接收的执行器。
     * @param ConfigValue 同步借用并复制的解析配置。
     * @return 持有解析状态的共享指针；构造异常直接传播。
     */
    [[nodiscard]] auto MakeResolverState(boost::asio::any_io_executor Executor, const Config& ConfigValue)
        -> std::shared_ptr<ResolverState>;

    /**
     * @brief 检查数值地址是否被冻结规则屏蔽。
     * @param Owner 同步借用的解析状态。
     * @param Address 同步借用的数值地址。
     * @return 命中黑名单时为 true，否则为 false。
     */
    [[nodiscard]] auto IsResolverBlacklisted(const ResolverState& Owner,
        const boost::asio::ip::address& Address)
        -> bool;

    /**
     * @brief 读取包含负缓存的累计命中数。
     * @param Owner 同步借用的解析状态。
     * @return 累计命中次数。
     * @note 须在解析器的串行执行域调用。
     */
    [[nodiscard]] auto ResolverHitCount(const ResolverState& Owner) noexcept
        -> std::uint64_t;

    /**
     * @brief 读取当前缓存条目数。
     * @param Owner 同步借用的解析状态。
     * @return 当前缓存条目数。
     * @note 须在解析器的串行执行域调用。
     */
    [[nodiscard]] auto ResolverSize(const ResolverState& Owner) noexcept
        -> std::size_t;

    /**
     * @brief 清空解析缓存。
     * @param[in,out] Owner 同步借用的解析状态。
     * @note 须在解析器的串行执行域调用。
     */
    auto ClearResolverCache(ResolverState& Owner)
        -> void;
} // namespace Prism::Network::Dns::Detail
