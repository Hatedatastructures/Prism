/**
 * @file Config.hpp
 * @brief DNS 上游、规则、查询策略与缓存配置。
 */

#pragma once

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/network_v4.hpp>
#include <boost/asio/ip/network_v6.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Network::Dns
{

    /**
     * @struct TransparentStringHash
     * @brief 支持异构查找的 FNV-1a 字符串哈希。
     */
    struct TransparentStringHash
    {
        /** @brief 标记支持透明查找。 */
        using is_transparent = void;

        /**
         * @brief 计算字符串哈希。
         * @param Value 待计算的字符串视图。
         * @return 对应的 FNV-1a 哈希值。
         */
        [[nodiscard]] auto operator()(const std::string_view Value) const noexcept
            -> std::size_t;
    };

    /**
     * @struct TransparentStringEqual
     * @brief 透明字符串相等比较（配合 TransparentStringHash）
     */
    struct TransparentStringEqual
    {
        /** @brief 标记支持透明查找。 */
        using is_transparent = void;

        /**
         * @brief 比较两个字符串视图。
         * @param Left 左侧字符串。
         * @param Right 右侧字符串。
         * @return 内容相同时为 true，否则为 false。
         */
        [[nodiscard]] auto operator()(const std::string_view Left,
            const std::string_view Right) const noexcept
            -> bool
        {
            return Left == Right;
        }
    };

    /**
     * @enum StalePolicy
     * @brief 缓存过期条目处理策略
     */
    enum class StalePolicy : std::uint8_t
    {
        /** @brief 读取过期条目时将其擦除并返回未命中。 */
        Discard,
        /** @brief 允许读取尚未清理的过期条目。 */
        Serve,
    };

    /**
     * @enum Protocol
     * @brief DNS 上游服务器协议类型
     */
    enum class Protocol : std::uint8_t
    {
        /** @brief UDP 上游，例如 udp://1.2.3.4。 */
        Udp,
        /** @brief TCP 上游，例如 tcp://1.2.3.4。 */
        Tcp,
        /** @brief TLS 上游，默认端口为 853。 */
        Tls,
        /** @brief HTTPS 上游，默认端口为 443。 */
        Https,
    };

    /**
     * @struct Server
     * @brief DNS 上游服务器配置
     */
    struct Server
    {
        /** @brief 上游地址字符串，不含 scheme 和端口。 */
        std::string Address;
        /** @brief 上游通信协议。 */
        Protocol Proto{Protocol::Udp};
        /** @brief TLS SNI 和 HTTP Host 使用的主机名。 */
        std::string Hostname;
        /** @brief 上游服务端口。 */
        std::uint16_t Port{53};
        /** @brief 单次查询超时，单位为毫秒；零表示使用全局默认值。 */
        std::uint32_t TimeoutMs{0};
        /** @brief DoH 查询路径。 */
        std::string HttpPath{"/dns-query"};
        /** @brief 是否跳过 TLS 证书验证。 */
        bool SkipCertCheck{false};
        /** @brief 是否复用连接；关闭时新建连接且不放入池中。 */
        bool KeepAlive{true};
    };

    /**
     * @enum Mode
     * @brief 多上游查询调度策略
     */
    enum class Mode : std::uint8_t
    {
        /** @brief 并发查询所有上游，选择含地址且 RTT 最低的成功响应。 */
        Fastest,
        /** @brief 并发查询上游，提前选取已完成且包含地址的成功响应。 */
        First,
        /** @brief 顺序查询，直到得到含地址或 NXDOMAIN 的成功响应。 */
        Fallback,
    };

    /**
     * @struct AddressRule
     * @brief 域名到预定义地址或否定应答的映射规则。
     */
    struct AddressRule
    {
        /** @brief 匹配域名，支持 *.xxx.com 形式的通配符。 */
        std::string Domain;
        /** @brief 映射的地址列表。 */
        std::vector<boost::asio::ip::address> Addresses;
        /** @brief 是否返回否定应答。 */
        bool Negative{false};
    };

    /**
     * @struct CnameRule
     * @brief DNS CNAME 重定向规则
     */
    struct CnameRule
    {
        /** @brief 匹配的源域名。 */
        std::string Domain;
        /** @brief CNAME 目标域名。 */
        std::string Target;
    };

    /**
     * @struct Config
     * @brief 聚合上游、查询策略、域名规则、黑名单和缓存参数。
     */
    struct Config
    {
        /** @brief 上游列表；为空时使用操作系统解析。 */
        std::vector<Server> Servers;
        /** @brief 多上游查询策略。 */
        Mode QueryMode{Mode::Fastest};
        /** @brief 地址映射规则。 */
        std::vector<AddressRule> AddressRules;
        /** @brief CNAME 重定向规则。 */
        std::vector<CnameRule> CnameRules;
        /** @brief 精确地址黑名单。 */
        std::vector<boost::asio::ip::address> AddressBlacklist;
        /** @brief IPv4 黑名单网段。 */
        std::vector<boost::asio::ip::network_v4> BlacklistV4;
        /** @brief IPv6 黑名单网段。 */
        std::vector<boost::asio::ip::network_v6> BlacklistV6;
        /** @brief 是否直接按出站公网策略屏蔽全部非公网地址。 */
        bool BlockNonPublic{false};

        /** @brief 是否启用结果缓存。 */
        bool CacheEnabled{true};
        /** @brief 是否禁用 IPv6 地址查询。 */
        bool DisableIpv6{false};
        /** @brief 查询超时时是否写入负缓存。 */
        bool NegativeOnTimeout{true};
        /** @brief 缓存条数上限；零表示不限制条数。 */
        std::size_t MaxCacheEntries{10000};

        /** @brief 响应未提供 TTL 时使用的正缓存时长。 */
        std::chrono::seconds CacheTtl{120};
        /** @brief 负缓存时长。 */
        std::chrono::seconds NegativeTtl{30};
        /** @brief 过期缓存条目的读取策略。 */
        StalePolicy CachePolicy{StalePolicy::Discard};
        /** @brief 缓存 TTL 下限，单位为秒。 */
        std::uint32_t TtlMin{0};
        /** @brief 缓存 TTL 上限，单位为秒。 */
        std::uint32_t TtlMax{86400};
        /** @brief 默认查询超时，单位为毫秒。 */
        std::uint32_t TimeoutMs{4000};
        /** @brief 每个上游的最大闲置连接数；零表示禁用连接池。 */
        std::size_t MaxConnsPerServer{4};
        /** @brief 每个协议连接池的闲置连接总数上限。 */
        std::size_t MaxIdleConnsPerPool{64};
        /** @brief 可并发合并查询的数量上限。 */
        std::size_t MaxFlights{4096};
        /** @brief 每个合并查询的等待方数量上限。 */
        std::size_t MaxWaitersPerFlight{64};
    };

    /**
     * @brief 解析上游服务器地址字符串。
     * @param Input 原始地址；支持 host:port、[ipv6]:port 和 HTTPS 路径。
     * @return 解析出的 Server；未识别的 scheme 不移除，协议保持 UDP。
     * @note UDP 和 TCP 默认端口为 53，TLS 为 853，HTTPS 为 443；有效显式端口覆盖默认值。
     */
    [[nodiscard]] auto ParseServer(std::string_view Input)
        -> Server;

} // namespace Prism::Network::Dns
