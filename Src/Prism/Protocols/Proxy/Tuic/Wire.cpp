/**
 * @file Wire.cpp
 * @brief TUIC 帧构建与解析实现。
 */
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>

#include <boost/asio/ip/address_v6.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <vector>

namespace Prism::Tuic
{
    auto EncodeAddress(const Address& Addr)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        if (EncodeAddress(Addr, Output))
        {
            return Output;
        }
        return {};
    }

    auto Build(const Message& MessageValue)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        const auto Payload = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(MessageValue.payload.data()), MessageValue.payload.size());
        BuildInto(MessageValue, Payload, Output);
        return Output;
    }

    auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output, std::size_t& Consumed)
        -> Error
    {
        Consumed = 0;
        if (Data.empty())
        {
            return Error::NeedMore;
        }
        Output.Type = static_cast<AddressType>(Data[0]);
        std::size_t Off = 1;
        switch (Output.Type)
        {
        case AddressType::Ipv4: {
            if (Data.size() - Off < 4 + 2)
            {
                return Error::NeedMore;
            }
            Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Data.data() + Off, 4),
                Output.Host);
            Off += 4;
            break;
        }
        case AddressType::Ipv6: {
            if (Data.size() - Off < 16 + 2)
            {
                return Error::NeedMore;
            }
            boost::asio::ip::address_v6::bytes_type Bytes{};
            std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Off), Bytes.size(), Bytes.begin());
            Output.Host = boost::asio::ip::address_v6(Bytes).to_string();
            Off += 16;
            break;
        }
        case AddressType::Domain: {
            if (Off >= Data.size())
            {
                return Error::NeedMore;
            }
            const auto Len = Data[Off++];
            if (Len == 0)
            {
                return Error::BadMessage;
            }
            if (Data.size() - Off < static_cast<std::size_t>(Len) + 2)
            {
                return Error::NeedMore;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Data.data() + Off), Len);
            Off += Len;
            break;
        }
        default:
            return Error::BadMessage;
        }
        Output.Port = static_cast<std::uint16_t>(Data[Off]) << 8 | Data[Off + 1];
        Consumed = Off + 2;
        return Error::None;
    }

    auto Parse(std::span<const std::uint8_t> Data, Message& Output, std::size_t& Consumed)
        -> Error
    {
        Consumed = 0;
        if (Data.size() < 2)
        {
            return Error::NeedMore;
        }
        if (Data[0] != ProtocolVersion)
        {
            return Error::BadMagic;
        }
        Output.Cmd = Data[1];
        std::size_t Off = 2;
        if (Output.Cmd == CmdAuthenticate)
        {
            return Error::BadMessage;
        }
        if (Output.Cmd == CmdPacket)
        {
            if (Data.size() - Off < 8)
            {
                return Error::NeedMore;
            }
            Output.AssocId = static_cast<std::uint16_t>(Data[Off]) << 8 | Data[Off + 1];
            Output.PktId = static_cast<std::uint16_t>(Data[Off + 2]) << 8 | Data[Off + 3];
            Output.FragTotal = Data[Off + 4];
            Output.FragId = Data[Off + 5];
            Output.Size = static_cast<std::uint16_t>(Data[Off + 6]) << 8 | Data[Off + 7];
            if (Output.FragTotal == 0 || Output.FragId >= Output.FragTotal)
            {
                return Error::BadMessage;
            }
            Off += 8;
        }
        else if (Output.Cmd == CmdDissociate)
        {
            if (Data.size() - Off < 2)
            {
                return Error::NeedMore;
            }
            Output.AssocId = static_cast<std::uint16_t>(Data[Off]) << 8 | Data[Off + 1];
            Consumed = Off + 2;
            return Error::None;
        }
        else if (Output.Cmd == CmdHeartbeat)
        {
            Consumed = Off;
            return Error::None;
        }
        else if (Output.Cmd != CmdConnect)
        {
            return Error::BadMessage;
        }
        if (Output.Cmd == CmdConnect)
        {
            std::size_t AddrConsumed = 0;
            const auto ErrorCode = ParseAddress(Data.subspan(Off), Output.dst, AddrConsumed);
            if (ErrorCode != Error::None)
            {
                return ErrorCode;
            }
            Off += AddrConsumed;
        }
        else
        {
            if (Data.size() - Off < 1)
            {
                return Error::NeedMore;
            }
            if (Data[Off] == static_cast<std::uint8_t>(AddressType::None))
            {
                if (Output.FragId == 0)
                {
                    return Error::BadMessage;
                }
                Output.dst = Address{};
                Output.dst.Type = AddressType::None;
                ++Off;
            }
            else
            {
                if (Output.FragId != 0)
                {
                    return Error::BadMessage;
                }
                std::size_t AddrConsumed = 0;
                const auto ErrorCode = ParseAddress(Data.subspan(Off), Output.dst, AddrConsumed);
                if (ErrorCode != Error::None)
                {
                    return ErrorCode;
                }
                Off += AddrConsumed;
            }
            if (Data.size() - Off < Output.Size)
            {
                return Error::NeedMore;
            }
            const auto* First = Data.data() + Off;
            Output.payload.assign(First, First + Output.Size);
            Consumed = Off + Output.Size;
            return Error::None;
        }
        Consumed = Data.size();
        return Error::None;
    }

    auto BuildAuthenticate(const std::array<std::uint8_t, UuidLen>& Uuid,
        const std::array<std::uint8_t, TokenLen>& Token)
        -> std::array<std::uint8_t, AuthenticateFrameLen>
    {
        std::array<std::uint8_t, AuthenticateFrameLen> Out{};
        Out[0] = ProtocolVersion;
        Out[1] = CmdAuthenticate;
        std::memcpy(Out.data() + 2, Uuid.data(), UuidLen);
        std::memcpy(Out.data() + 2 + UuidLen, Token.data(), TokenLen);
        return Out;
    }

    auto ParseAuthenticate(std::span<const std::uint8_t> Data, AuthenticateFrame& Out, std::size_t& Consumed)
        -> Error
    {
        Consumed = 0;
        if (Data.size() < AuthenticateFrameLen)
        {
            return Error::NeedMore;
        }
        if (Data[0] != ProtocolVersion || Data[1] != CmdAuthenticate)
        {
            return Error::BadMagic;
        }
        std::memcpy(Out.Uuid.data(), Data.data() + 2, UuidLen);
        std::memcpy(Out.Token.data(), Data.data() + 2 + UuidLen, TokenLen);
        Consumed = AuthenticateFrameLen;
        return Error::None;
    }

} // namespace Prism::Tuic
