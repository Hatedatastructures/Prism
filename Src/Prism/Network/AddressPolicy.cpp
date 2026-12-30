/**
 * @file AddressPolicy.cpp
 * @brief 出站 IP 地址安全策略与私有网段过滤实现。
 */
#include <Prism/Network/AddressPolicy.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>

namespace Prism::Network
{
    namespace
    {
        namespace Ip = boost::asio::ip;

        [[nodiscard]] auto IsPublicIpv4(const Ip::address_v4& Address) noexcept
            -> bool
        {
            const std::uint32_t Value = Address.to_uint();
            if ((Value & 0xFF000000U) == 0x00000000U || (Value & 0xFF000000U) == 0x0A000000U ||
                (Value & 0xFFC00000U) == 0x64400000U || (Value & 0xFF000000U) == 0x7F000000U ||
                (Value & 0xFFFF0000U) == 0xA9FE0000U || (Value & 0xFFF00000U) == 0xAC100000U ||
                (Value & 0xFFFFFF00U) == 0xC0000000U || (Value & 0xFFFFFF00U) == 0xC0586300U ||
                (Value & 0xFFFF0000U) == 0xC0A80000U || (Value & 0xFFFE0000U) == 0xC6120000U ||
                (Value & 0xE0000000U) == 0xE0000000U)
            {
                return false;
            }
            return true;
        }

        [[nodiscard]] auto ExtractTailIpv4(const Ip::address_v6::bytes_type& Bytes) noexcept
            -> Ip::address_v4
        {
            return Ip::address_v4(
                std::array<unsigned char, 4>{Bytes[12], Bytes[13], Bytes[14], Bytes[15]});
        }

        [[nodiscard]] auto HasPrefix(const Ip::address_v6::bytes_type& Bytes,
            std::initializer_list<unsigned char> Prefix) noexcept
            -> bool
        {
            return std::equal(Prefix.begin(), Prefix.end(), Bytes.begin());
        }

        [[nodiscard]] auto IsPublicIpv6(const Ip::address_v6& Address) noexcept
            -> bool
        {
            if (Address.is_v4_mapped())
            {
                return IsPublicIpv4(Ip::make_address_v4(Ip::v4_mapped, Address));
            }
            if (Address.is_unspecified() || Address.is_loopback() || Address.is_multicast() ||
                Address.is_link_local() || Address.is_site_local())
            {
                return false;
            }
            const auto Bytes = Address.to_bytes();
            if ((Bytes[0] & 0xFEU) == 0xFCU)
            {
                return false;
            }
            if (Bytes[0] == 0x20U && Bytes[1] == 0x02U)
            {
                return false;
            }
            if (HasPrefix(Bytes, {0x20U, 0x01U, 0x00U, 0x00U}) ||
                HasPrefix(Bytes, {0x20U, 0x01U, 0x0DU, 0xB8U}) ||
                HasPrefix(Bytes, {0x20U, 0x01U, 0x00U, 0x02U, 0x00U, 0x00U}))
            {
                return false;
            }
            if (Bytes[0] == 0x20U && Bytes[1] == 0x01U && Bytes[2] == 0x00U &&
                ((Bytes[3] & 0xF0U) == 0x10U || (Bytes[3] & 0xF0U) == 0x20U))
            {
                return false;
            }
            if (HasPrefix(Bytes, {0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U}))
            {
                return false;
            }
            if (HasPrefix(Bytes, {0x00U, 0x64U, 0xFFU, 0x9BU, 0x00U, 0x01U}))
            {
                return false;
            }
            if (HasPrefix(Bytes,
                    {0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, 0x00U, 0x00U}))
            {
                return false;
            }
            if (HasPrefix(Bytes,
                    {0x00U, 0x64U, 0xFFU, 0x9BU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U}) ||
                HasPrefix(Bytes,
                    {0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U}))
            {
                return IsPublicIpv4(ExtractTailIpv4(Bytes));
            }
            return true;
        }
    } // namespace

    auto IsPublicAddress(const boost::asio::ip::address& Address) noexcept
        -> bool
    {
        if (Address.is_v4())
        {
            return IsPublicIpv4(Address.to_v4());
        }
        if (Address.is_v6())
        {
            return IsPublicIpv6(Address.to_v6());
        }
        return false;
    }

    auto IsAllowedOutboundAddress(const boost::asio::ip::address& Address,
        const OutboundPolicy Policy) noexcept
        -> bool
    {
        if (Policy == OutboundPolicy::AllowAll)
        {
            return true;
        }
        return IsPublicAddress(Address);
    }

    auto ResolveOutboundPolicy(const bool AllowPrivateOutbound) noexcept
        -> OutboundPolicy
    {
        if (AllowPrivateOutbound)
        {
            return OutboundPolicy::AllowAll;
        }
        return OutboundPolicy::PublicOnly;
    }

    auto PopulatePrivateBlacklists(std::vector<boost::asio::ip::network_v4>& BlacklistV4,
        std::vector<boost::asio::ip::network_v6>& BlacklistV6)
        -> void
    {
        BlacklistV4.emplace_back(Ip::address_v4(0x00000000U), 8);
        BlacklistV4.emplace_back(Ip::address_v4(0x0A000000U), 8);
        BlacklistV4.emplace_back(Ip::address_v4(0x64400000U), 10);
        BlacklistV4.emplace_back(Ip::address_v4(0x7F000000U), 8);
        BlacklistV4.emplace_back(Ip::address_v4(0xA9FE0000U), 16);
        BlacklistV4.emplace_back(Ip::address_v4(0xAC100000U), 12);
        BlacklistV4.emplace_back(Ip::address_v4(0xC0000000U), 24);
        BlacklistV4.emplace_back(Ip::address_v4(0xC0586300U), 24);
        BlacklistV4.emplace_back(Ip::address_v4(0xC0A80000U), 16);
        BlacklistV4.emplace_back(Ip::address_v4(0xC6120000U), 15);
        BlacklistV4.emplace_back(Ip::address_v4(0xE0000000U), 3);

        BlacklistV6.emplace_back(Ip::address_v6::any(), 128);
        BlacklistV6.emplace_back(Ip::address_v6::loopback(), 128);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
                0x00U, 0xFFU, 0xFFU, 0x00U, 0x00U}),
            96);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x00U, 0x64U, 0xFFU, 0x9BU, 0x00U, 0x01U}), 48);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x01U, 0x00U}), 64);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x01U, 0x00U, 0x00U}), 32);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x01U, 0x00U, 0x02U}), 48);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x01U, 0x00U, 0x10U}), 28);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x01U, 0x00U, 0x20U}), 28);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x01U, 0x0DU, 0xB8U}), 32);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0x20U, 0x02U}), 16);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0xFCU}), 7);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0xFEU, 0x80U}), 10);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0xFEU, 0xC0U}), 10);
        BlacklistV6.emplace_back(
            Ip::address_v6(std::array<unsigned char, 16>{0xFFU}), 8);
        for (const auto& V4Net : BlacklistV4)
        {
            const auto V4Bytes = V4Net.network().to_bytes();
            const std::array<unsigned char, 16> MappedBytes{0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
                0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, V4Bytes[0], V4Bytes[1], V4Bytes[2], V4Bytes[3]};
            BlacklistV6.emplace_back(Ip::address_v6(MappedBytes),
                static_cast<unsigned short>(96U + V4Net.prefix_length()));
        }
    }
} // namespace Prism::Network
