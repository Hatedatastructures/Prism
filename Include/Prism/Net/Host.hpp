/** @file Host.hpp @brief 固定容量目标主机及显式文本、wire 地址边界。 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/DomainName.hpp>
#include <boost/asio/ip/address.hpp>
#include <array>
#include <expected>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>

namespace Prism::Network
{
    /** @brief 按值持有四字节 IPv4 地址。 */
    struct Ipv4Bytes final
    {
        /** @brief 网络序地址字节。 */
        std::array<unsigned char, 4> Bytes{};

        /**
         * @brief 比较 IPv4 地址字节。
         * @param 1 要比较的地址。
         * @return 字节相同时返回 true，否则返回 false。
         */
        auto operator==(const Ipv4Bytes&) const
            -> bool = default;
    };

    /** @brief 按值持有十六字节 IPv6 地址。 */
    struct Ipv6Bytes final
    {
        /** @brief 网络序地址字节。 */
        std::array<unsigned char, 16> Bytes{};

        /**
         * @brief 比较 IPv6 地址字节。
         * @param 1 要比较的地址。
         * @return 字节相同时返回 true，否则返回 false。
         */
        auto operator==(const Ipv6Bytes&) const
            -> bool = default;
    };

    /** @brief 值拥有全部地址；空值只用于无目标的 mux/root，不拥有 I/O 或关闭责任。 */
    class Host final
    {
    public:
        /** @brief 空主机、数值地址或域名的拥有型值。 */
        using Value = std::variant<std::monostate, Ipv4Bytes, Ipv6Bytes, DomainName>;

        /** @brief 创建空主机。 */
        Host() = default;

        /**
         * @brief 创建 IPv4 主机。
         * @param Address 按值接收的 IPv4 地址。
         */
        explicit Host(Ipv4Bytes Address) : Value_(Address)
        {
        }

        /**
         * @brief 创建 IPv6 主机。
         * @param Address 按值接收的 IPv6 地址。
         */
        explicit Host(Ipv6Bytes Address) : Value_(Address)
        {
        }

        /**
         * @brief 创建域名主机。
         * @param Domain 按值接收的规范化域名。
         */
        explicit Host(DomainName Domain) : Value_(std::move(Domain))
        {
        }

        /**
         * @brief 查询主机是否为空。
         * @return 空主机返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return std::holds_alternative<std::monostate>(Value_);
        }

        /**
         * @brief 借用保存的主机值。
         * @return 内部值的引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Get() const& noexcept
            -> const Value&
        {
            return Value_;
        }

        /**
         * @brief 禁止从临时主机借用内部值，避免引用悬垂。
         * @return 此操作已禁用。
         */
        auto Get() const&&
            -> const Value& = delete;

        /**
         * @brief 比较两个主机值。
         * @param 1 要比较的主机。
         * @return 地址类型和值均相同时返回 true，否则返回 false。
         */
        auto operator==(const Host&) const
            -> bool = default;

    private:
        /** @brief 由本对象拥有的主机值。 */
        Value Value_;
    };

    /** @brief 输入主机的显式编码。 */
    enum class HostEncoding
    {
        /** @brief 域名文本。 */
        Domain,
        /** @brief IPv4 文本。 */
        Ipv4Text,
        /** @brief IPv6 文本。 */
        Ipv6Text,
        /** @brief 四字节 IPv4 地址。 */
        Ipv4Bytes,
        /** @brief 十六字节 IPv6 地址。 */
        Ipv6Bytes,
    };

    /**
     * @brief 按指定编码解析主机，不按输入长度猜测类型。
     * @param Encoding 输入使用的地址编码。
     * @param Input 同步借用的文本或地址字节。
     * @return 成功返回拥有型主机，编码或输入无效时返回 InvalidArgument。
     */
    [[nodiscard]] auto DecodeHost(HostEncoding Encoding, std::string_view Input) noexcept
        -> std::expected<Host, Prism::Fault::Failure>;

    /**
     * @brief 将冷配置文本解析为数值地址或域名。
     * @param Input 同步借用的主机文本；含冒号时按 IPv6 文本解析。
     * @return 成功返回拥有型主机；数值地址和域名均无效时返回错误。
     * @details 不含冒号时先尝试 IPv4，再尝试域名。
     */
    [[nodiscard]] auto ParseHost(std::string_view Input) noexcept
        -> std::expected<Host, Prism::Fault::Failure>;

    /**
     * @brief 将数值主机转换为 Asio 地址。
     * @param Input 要转换的主机。
     * @return 数值地址返回转换结果，域名或空主机返回空值；不执行 DNS。
     */
    [[nodiscard]] auto IpAddress(const Host& Input) noexcept
        -> std::optional<boost::asio::ip::address>;

} // namespace Prism::Network
