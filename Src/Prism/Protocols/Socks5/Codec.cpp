/**
 * @file Codec.cpp
 * @brief SOCKS5 地址、消息和认证编解码实现。
 */

#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/AuthCodec.hpp>
#include <Prism/Protocols/Socks5/MsgCodec.hpp>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Socks5
{
    namespace Detail
    {
        [[nodiscard]] auto FormatIpv4(const std::uint8_t* Bytes, std::string& Host)
            -> bool
        {
            std::array<char, 16> Buffer{};
            auto* Cursor = Buffer.data();
            for (std::size_t Index = 0; Index < 4; ++Index)
            {
                if (Index != 0)
                {
                    *Cursor++ = '.';
                }
                const auto [End, ErrorCode] = std::to_chars(Cursor, Buffer.data() + Buffer.size(),
                                                            static_cast<unsigned int>(Bytes[Index]));
                if (ErrorCode != std::errc{})
                {
                    return false;
                }
                Cursor = End;
            }
            Host.assign(Buffer.data(), Cursor);
            return true;
        }

    } // namespace Detail

    [[nodiscard]] auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output,
                                    std::size_t& Consumed)
        -> Error
    {
        if (Data.empty())
        {
            return Error::NeedMore;
        }
        Output.Type = static_cast<AddressType>(Data[0]);
        std::size_t Off = 1;
        switch (Output.Type)
        {
        case AddressType::Ipv4: {
            if (Data.size() < Off + 4 + 2)
            {
                return Error::NeedMore;
            }
            if (!Detail::FormatIpv4(Data.data() + Off, Output.Host))
            {
                return Error::BadMessage;
            }
            Off += 4;
            break;
        }
        case AddressType::Ipv6: {
            if (Data.size() < Off + 16 + 2)
            {
                return Error::NeedMore;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Data.data() + Off), 16);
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
            if (Data.size() < Off + Len + 2)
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

    [[nodiscard]] auto ParseGreeting(std::span<const std::uint8_t> Data, Greeting& Output,
                                     std::size_t& Consumed)
        -> Error
    {
        if (Data.size() < 2)
        {
            return Error::NeedMore;
        }
        Output.Ver = Data[0];
        if (Output.Ver != Version)
        {
            return Error::BadMagic;
        }
        const auto NMethods = Data[1];
        if (Data.size() < 2 + NMethods)
        {
            return Error::NeedMore;
        }
        Output.Methods.assign(Data.begin() + 2, Data.begin() + 2 + NMethods);
        Consumed = 2 + NMethods;
        return Error::None;
    }

    [[nodiscard]] auto ParseMethodReply(std::span<const std::uint8_t> Data, MethodReply& Output)
        -> Error
    {
        if (Data.size() < 2)
        {
            return Error::NeedMore;
        }
        Output.Ver = Data[0];
        if (Output.Ver != Version)
        {
            return Error::BadMagic;
        }
        Output.Method = static_cast<AuthMethod>(Data[1]);
        return Error::None;
    }

    [[nodiscard]] auto BuildRequest(const Request& RequestValue)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        BuildRequest(RequestValue, Output);
        return Output;
    }

    [[nodiscard]] auto ParseRequest(std::span<const std::uint8_t> Data, Request& Output,
                                    std::size_t& Consumed)
        -> Error
    {
        if (Data.size() < 4)
        {
            return Error::NeedMore;
        }
        Output.Ver = Data[0];
        if (Output.Ver != Version)
        {
            return Error::BadMagic;
        }
        Output.Cmd = static_cast<Command>(Data[1]);
        if (Output.Cmd != Command::Connect && Output.Cmd != Command::UdpAssociate)
        {
            return Error::Unsupported;
        }
        Output.Rsv = Data[2];
        if (Output.Rsv != 0)
        {
            return Error::BadMessage;
        }
        std::size_t AddressConsumed = 0;
        const auto ErrorCode = ParseAddress(Data.subspan(3), Output.Target, AddressConsumed);
        if (ErrorCode != Error::None)
        {
            return ErrorCode;
        }
        Consumed = 3 + AddressConsumed;
        return Error::None;
    }

    [[nodiscard]] auto BuildReply(const Reply& ReplyValue)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        BuildReply(ReplyValue, Output);
        return Output;
    }

    [[nodiscard]] auto ParseReply(std::span<const std::uint8_t> Data, Reply& Output, std::size_t& Consumed)
        -> Error
    {
        if (Data.size() < 4)
        {
            return Error::NeedMore;
        }
        Output.Ver = Data[0];
        if (Output.Ver != Version)
        {
            return Error::BadMagic;
        }
        Output.Code = static_cast<ReplyCode>(Data[1]);
        Output.Rsv = Data[2];
        if (Output.Rsv != 0)
        {
            return Error::BadMessage;
        }
        std::size_t AddressConsumed = 0;
        const auto ErrorCode = ParseAddress(Data.subspan(3), Output.Bind, AddressConsumed);
        if (ErrorCode != Error::None)
        {
            return ErrorCode;
        }
        Consumed = 3 + AddressConsumed;
        return Error::None;
    }

    [[nodiscard]] auto BuildUdpDatagram(const Address& Target, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        BuildUdpDatagram(Target, Payload, Output);
        return Output;
    }

    [[nodiscard]] auto ParseUdpDatagram(std::span<const std::uint8_t> Data, Address& Target,
                                        std::span<const std::uint8_t>& Payload)
        -> Error
    {
        if (Data.size() < 3)
        {
            return Error::NeedMore;
        }
        if (Data[0] != 0x00 || Data[1] != 0x00)
        {
            return Error::BadMagic;
        }
        if (Data[2] != 0x00)
        {
            return Error::Unsupported;
        }
        std::size_t AddressConsumed = 0;
        const auto ErrorCode = ParseAddress(Data.subspan(3), Target, AddressConsumed);
        if (ErrorCode != Error::None)
        {
            return ErrorCode;
        }
        Payload = Data.subspan(3 + AddressConsumed);
        return Error::None;
    }

    [[nodiscard]] auto ParseUserpassReply(std::span<const std::uint8_t> Data)
        -> Error
    {
        if (Data.size() < 2)
        {
            return Error::NeedMore;
        }
        if (Data[0] != 0x01)
        {
            return Error::BadMagic;
        }
        if (Data[1] == 0x00)
        {
            return Error::None;
        }
        return Error::BadAuth;
    }

} // namespace Prism::Socks5
