/**
 * @file Address.hpp
 * @brief 协议共用的地址文本解析及地址体构建与解析。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Target.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace Prism::Protocol::Common
{

    namespace Net = boost::asio;

    /**
     * @brief 将点分十进制 IPv4 文本解析为四字节地址。
     * @param Text 待解析文本。
     * @param[out] Output 输出地址字节；非法输入时置全零。
     * @return 文本合法时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseIpv4Text(std::string_view Text, std::array<std::uint8_t, 4>& Output)
        -> bool;

    /**
     * @brief 将四字节 IPv4 格式化为点分十进制文本。
     * @param Bytes 四个网络字节序 IPv4 字节。
     * @param[out] Output 接收结果的字符串。
     */
    auto FormatIpv4(std::span<const std::uint8_t, 4> Bytes, std::string& Output)
        -> void;

    /**
     * @brief 将地址类型与地址体追加到缓冲，不含端口。
     * @tparam Addr 含 Type 与 Host 字段的协议地址类型。
     * @tparam Alloc 输出缓冲分配器。
     * @param AddressValue 目标地址；IPv6 先按文本解析，失败时接受 16 字节原始地址。
     * @param[in,out] Output 接收追加字节的缓冲，可能发生分配。
     * @return 构建成功为 true；地址类型或内容无效时为 false，且不追加字节。
     * @details 类型字节取自 Type 的枚举值。
     */
    template <typename Addr, typename Alloc>
    inline auto EncodeAddressBody(const Addr& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        using EnumT = std::decay_t<decltype(AddressValue.Type)>;
        if (AddressValue.Type == EnumT::Ipv4)
        {
            std::array<std::uint8_t, 4> Ipv4Bytes{};
            if (!ParseIpv4Text(AddressValue.Host, Ipv4Bytes))
            {
                return false;
            }
            Output.push_back(static_cast<std::uint8_t>(AddressValue.Type));
            Output.insert(Output.end(), Ipv4Bytes.begin(), Ipv4Bytes.end());
            return true;
        }
        if (AddressValue.Type == EnumT::Ipv6)
        {
            std::array<std::uint8_t, 16> Bytes{};
            boost::system::error_code ErrorCode;
            const auto Ipv6 = Net::ip::make_address_v6(AddressValue.Host, ErrorCode);
            if (!ErrorCode)
            {
                Bytes = Ipv6.to_bytes();
            }
            else if (AddressValue.Host.size() == Bytes.size())
            {
                std::memcpy(Bytes.data(), AddressValue.Host.data(), Bytes.size());
            }
            else
            {
                return false;
            }
            Output.push_back(static_cast<std::uint8_t>(AddressValue.Type));
            Output.insert(Output.end(), Bytes.begin(), Bytes.end());
            return true;
        }
        if (AddressValue.Type == EnumT::Domain)
        {
            if (AddressValue.Host.empty() || AddressValue.Host.size() > 0xFF)
            {
                return false;
            }
            Output.push_back(static_cast<std::uint8_t>(AddressValue.Type));
            Output.push_back(static_cast<std::uint8_t>(AddressValue.Host.size()));
            Output.insert(Output.end(), AddressValue.Host.begin(), AddressValue.Host.end());
            return true;
        }
        return false;
    }

    /**
     * @brief 将地址类型、地址体和大端端口追加到缓冲。
     * @tparam Addr 含 Type、Host 和 Port 字段的协议地址类型。
     * @tparam Alloc 输出缓冲分配器。
     * @param AddressValue 目标地址；IPv6 先按文本解析，失败时接受 16 字节原始地址。
     * @param[in,out] Output 接收追加字节的缓冲，可能发生分配。
     * @return 构建成功为 true；地址类型或内容无效时为 false，且不追加字节。
     * @details 类型字节取自 Type 的枚举值。
     */
    template <typename Addr, typename Alloc>
    inline auto EncodeAddress(const Addr& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        if (!EncodeAddressBody(AddressValue, Output))
        {
            return false;
        }
        Output.push_back(static_cast<std::uint8_t>((AddressValue.Port >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(AddressValue.Port & 0xFF));
        return true;
    }

    /**
     * @brief 读取已知类型的地址体，不读取端口。
     * @tparam Ipv6Encoding IPv6 地址写入 Host 时采用的编码格式。
     * @tparam AllowEmptyDomain 是否允许域名长度为 0。
     * @tparam Addr 含 Type 和 Host 字段的协议地址类型。
     * @tparam ReadExact 返回 awaitable<bool> 的精确读取器类型；true 表示失败。
     * @param[in,out] AddressValue 预置 Type 的地址；成功时写入 Host，须保持有效至协程完成。
     * @param ReadFunction 按值持有的读取器；其借用对象须在协程完成前保持有效。
     * @return 等待读取结束；成功为 None，读取失败为 IoError，类型或长度无效为 BadMessage。
     * @details IPv4 转文本，IPv6 按指定编码保存。
     */
    template <Prism::Network::HostEncoding Ipv6Encoding = Prism::Network::HostEncoding::Ipv6Text,
        bool AllowEmptyDomain = true, typename Addr, typename ReadExact>
    [[nodiscard]] inline auto ReadAddressBody(Addr& AddressValue, ReadExact ReadFunction)
        -> Net::awaitable<Prism::Error>
    {
        using EnumT = std::decay_t<decltype(AddressValue.Type)>;
        if (AddressValue.Type == EnumT::Ipv4)
        {
            std::array<std::uint8_t, 4> Ipv4Bytes{};
            if (co_await ReadFunction(std::span<std::uint8_t>(Ipv4Bytes)))
            {
                co_return Prism::Error::IoError;
            }
            FormatIpv4(std::span<const std::uint8_t, 4>(Ipv4Bytes), AddressValue.Host);
        }
        else if (AddressValue.Type == EnumT::Ipv6)
        {
            std::array<std::uint8_t, 16> Ipv6Bytes{};
            if (co_await ReadFunction(std::span<std::uint8_t>(Ipv6Bytes)))
            {
                co_return Prism::Error::IoError;
            }
            if constexpr (Ipv6Encoding == Prism::Network::HostEncoding::Ipv6Bytes)
            {
                AddressValue.Host.assign(reinterpret_cast<const char*>(Ipv6Bytes.data()), Ipv6Bytes.size());
            }
            else
            {
                AddressValue.Host = Net::ip::make_address_v6(Ipv6Bytes).to_string();
            }
        }
        else if (AddressValue.Type == EnumT::Domain)
        {
            std::array<std::uint8_t, 1> Length{};
            if (co_await ReadFunction(std::span<std::uint8_t>(Length)))
            {
                co_return Prism::Error::IoError;
            }
            if constexpr (!AllowEmptyDomain)
            {
                if (Length[0] == 0)
                {
                    co_return Prism::Error::BadMessage;
                }
            }
            std::array<std::uint8_t, 255> Host{};
            if (co_await ReadFunction(std::span<std::uint8_t>(Host.data(), Length[0])))
            {
                co_return Prism::Error::IoError;
            }
            AddressValue.Host.assign(reinterpret_cast<const char*>(Host.data()), Length[0]);
        }
        else
        {
            co_return Prism::Error::BadMessage;
        }
        co_return Prism::Error::None;
    }

    /**
     * @brief 将协议 wire 地址转换为拥有完整地址的网络目标。
     * @tparam Ipv6Encoding IPv6 地址在 Host 中的表示格式。
     * @tparam Addr 含 Type、Host 和 Port 字段的协议地址类型。
     * @param Input 借用的协议地址。
     * @return 成功返回拥有地址与端口的转发目标；类型或主机无效时返回错误。
     */
    template <Prism::Network::HostEncoding Ipv6Encoding = Prism::Network::HostEncoding::Ipv6Bytes,
        typename Addr>
    [[nodiscard]] inline auto ToNetworkTarget(const Addr& Input)
        -> std::expected<Prism::Network::Target, Prism::Fault::Failure>
    {
        using EnumT = std::decay_t<decltype(Input.Type)>;
        auto Encoding = Prism::Network::HostEncoding::Domain;
        if (Input.Type == EnumT::Ipv4)
        {
            Encoding = Prism::Network::HostEncoding::Ipv4Text;
        }
        else if (Input.Type == EnumT::Ipv6)
        {
            Encoding = Ipv6Encoding;
        }
        else if (Input.Type != EnumT::Domain)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, {}});
        }
        auto Host = Prism::Network::DecodeHost(Encoding, Input.Host);
        if (!Host)
        {
            return std::unexpected(Host.error());
        }
        return Prism::Network::Target{std::move(*Host), Input.Port, Prism::Network::RouteKind::Forward};
    }
} // namespace Prism::Protocol::Common
