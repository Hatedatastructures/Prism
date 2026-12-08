/**
 * @file Address.hpp
 * @brief Hysteria2 包地址格式化与解析的模板实现。
 */
#pragma once

#include <Prism/Protocols/Proxy/Hysteria2/Packet/Packet.hpp>

namespace Prism::Hysteria2
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Dgram<Memory>::AddressText(const Address& AddressValue)
        -> std::string
    {
        std::array<char, 5> PortText{};
        const auto PortEnd =
            std::to_chars(PortText.data(), PortText.data() + PortText.size(), AddressValue.Port).ptr;
        const auto PortSize = static_cast<std::size_t>(PortEnd - PortText.data());
        std::string Result;
        const auto BaseCapacity = AddressValue.Host.size() + 1U + PortSize;
        auto BracketBytes = 0U;
        if (AddressValue.Type == AddressType::Ipv6)
        {
            BracketBytes = 2U;
        }
        Result.reserve(BaseCapacity + BracketBytes);
        if (AddressValue.Type == AddressType::Ipv6)
        {
            Result.push_back('[');
            Result += AddressValue.Host;
            Result.push_back(']');
        }
        else
        {
            Result += AddressValue.Host;
        }
        Result += ':';
        Result.append(PortText.data(), PortSize);
        return Result;
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Dgram<Memory>::ParseEndpoint(std::string_view Text, Address* Output)
        -> bool
    {
        std::string_view Host;
        std::string_view PortText;
        AddressType Type;
        if (Text.starts_with('['))
        {
            const auto Close = Text.find(']');
            if (Close == std::string_view::npos || Close + 1 >= Text.size() || Text[Close + 1] != ':')
            {
                return false;
            }
            Host = Text.substr(1, Close - 1);
            PortText = Text.substr(Close + 2);
            Type = AddressType::Ipv6;
        }
        else
        {
            const auto Colon = Text.rfind(':');
            if (Colon == std::string_view::npos || Colon == 0)
            {
                return false;
            }
            Host = Text.substr(0, Colon);
            PortText = Text.substr(Colon + 1);
            if (Host.find(':') == std::string_view::npos &&
                Host.find_first_not_of("0123456789.") == std::string_view::npos)
            {
                Type = AddressType::Ipv4;
            }
            else
            {
                Type = AddressType::Domain;
            }
        }
        if (Output)
            Output->Type = Type;
        if (Host.empty())
        {
            return false;
        }
        if (Type == AddressType::Ipv4)
        {
            std::array<std::uint8_t, 4> Bytes{};
            if (!Prism::Protocol::Common::ParseIpv4Text(Host, Bytes))
            {
                return false;
            }
        }
        else if (Type == AddressType::Ipv6)
        {
            boost::system::error_code ErrorCode;
            (void)Net::ip::make_address_v6(Host, ErrorCode);
            if (ErrorCode)
            {
                return false;
            }
        }
        std::uint32_t Port = 0;
        const auto [End, ErrorCode] =
            std::from_chars(PortText.data(), PortText.data() + PortText.size(), Port);
        if (ErrorCode != std::errc{} || End != PortText.data() + PortText.size() || Port > 65535)
        {
            return false;
        }
        if (Output)
        {
            Output->Host.assign(Host.data(), Host.size());
            Output->Port = static_cast<std::uint16_t>(Port);
        }
        return true;
    }
} // namespace Prism::Hysteria2
