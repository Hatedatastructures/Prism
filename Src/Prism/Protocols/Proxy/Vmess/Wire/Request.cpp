/**
 * @file Request.cpp
 * @brief VMess 请求头和握手状态机实现。
 */

#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>

#include <boost/asio/ip/address_v6.hpp>

#include <algorithm>
#include <cstring>
#include <limits>

namespace Prism::Vmess
{
    [[nodiscard]] auto BuildRequestHeader(const RequestHeader& Header, const RequestMeta& Metadata)
        -> std::vector<std::uint8_t>
    {
        constexpr auto ReserveOverhead = std::size_t{64};
        if (Header.Target.Host.size() > (std::numeric_limits<std::size_t>::max)() - ReserveOverhead)
        {
            return {};
        }
        std::vector<std::uint8_t> Output;
        Output.reserve(ReserveOverhead + Header.Target.Host.size());
        Output.push_back(Header.Version);
        Output.insert(Output.end(), Metadata.iv.begin(), Metadata.iv.end());
        Output.insert(Output.end(), Metadata.key.begin(), Metadata.key.end());
        Output.push_back(Metadata.v);
        Output.push_back(static_cast<std::uint8_t>(Header.opt));
        Output.push_back(
            static_cast<std::uint8_t>(((Metadata.p & 0x0F) << 4) | static_cast<std::uint8_t>(Header.sec)));
        Output.push_back(Header.reserved);
        Output.push_back(static_cast<std::uint8_t>(Header.Cmd));
        Output.push_back(static_cast<std::uint8_t>((Header.Target.Port >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(Header.Target.Port & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(Header.Target.Type));
        switch (Header.Target.Type)
        {
        case AddressType::Ipv4: {
            std::array<std::uint8_t, 4> Ipv4Bytes{};
            std::size_t Part = 0;
            std::uint32_t Octet = 0;
            for (const auto Character : Header.Target.Host)
            {
                if (Character == '.')
                {
                    if (Part >= 4 || Octet > 255)
                    {
                        return {};
                    }
                    Ipv4Bytes[Part++] = static_cast<std::uint8_t>(Octet);
                    Octet = 0;
                }
                else if (Character >= '0' && Character <= '9')
                {
                    const auto Digit = static_cast<std::uint32_t>(Character - '0');
                    if (Octet > (255 - Digit) / 10)
                    {
                        return {};
                    }
                    Octet = Octet * 10 + Digit;
                }
                else
                {
                    return {};
                }
            }
            if (Part != 3 || Octet > 255)
            {
                return {};
            }
            Ipv4Bytes[Part] = static_cast<std::uint8_t>(Octet);
            Output.insert(Output.end(), Ipv4Bytes.begin(), Ipv4Bytes.end());
            break;
        }
        case AddressType::Ipv6: {
            boost::system::error_code Ec;
            const auto V6 = Net::ip::make_address_v6(Header.Target.Host, Ec);
            if (!Ec)
            {
                const auto Bytes = V6.to_bytes();
                Output.insert(Output.end(), Bytes.begin(), Bytes.end());
            }
            else
            {
                if (Header.Target.Host.size() != 16)
                {
                    return {};
                }
                Output.insert(Output.end(), Header.Target.Host.begin(), Header.Target.Host.end());
            }
            break;
        }
        case AddressType::Domain: {
            if (Header.Target.Host.empty() || Header.Target.Host.size() > 0xFF)
            {
                return {};
            }
            Output.push_back(static_cast<std::uint8_t>(Header.Target.Host.size()));
            Output.insert(Output.end(), Header.Target.Host.begin(), Header.Target.Host.end());
            break;
        }
        default:
            return {};
        }
        for (std::uint8_t I = 0; I < Metadata.p; ++I)
        {
            Output.push_back(0);
        }
        const auto Hash = detail::Fnv1a32(Output);
        Output.push_back(static_cast<std::uint8_t>((Hash >> 24) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>((Hash >> 16) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>((Hash >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(Hash & 0xFF));
        return Output;
    }

    [[nodiscard]] auto ParseRequestHeader(std::span<const std::uint8_t> Data, RequestHeader& Header,
        RequestMetaOut& Metadata)
        -> Error
    {
        if (Data.size() < 41)
        {
            return Error::NeedMore;
        }
        Header.Version = Data[0];
        if (Header.Version != ProtocolVersion)
        {
            return Error::BadMagic;
        }
        std::memcpy(Metadata.iv.data(), Data.data() + 1, 16);
        std::memcpy(Metadata.key.data(), Data.data() + 17, 16);
        Metadata.v = Data[33];
        Header.opt = Data[34];
        Header.sec = static_cast<Security>(Data[35] & 0x0F);
        Header.reserved = Data[36];
        Header.Cmd = Data[37];
        Header.Target.Port = static_cast<std::uint16_t>(Data[38]) << 8 | Data[39];
        Header.Target.Type = static_cast<AddressType>(Data[40]);
        std::size_t Off = 41;
        switch (Header.Target.Type)
        {
        case AddressType::Ipv4: {
            if (Data.size() - Off < 4)
            {
                return Error::NeedMore;
            }
            Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Data.data() + Off, 4),
                Header.Target.Host);
            Off += 4;
            break;
        }
        case AddressType::Ipv6: {
            if (Data.size() - Off < 16)
            {
                return Error::NeedMore;
            }
            Header.Target.Host.assign(reinterpret_cast<const char*>(Data.data() + Off), 16);
            Off += 16;
            break;
        }
        case AddressType::Domain: {
            if (Off >= Data.size())
            {
                return Error::NeedMore;
            }
            const auto Length = Data[Off++];
            if (Length == 0)
            {
                return Error::BadMessage;
            }
            if (Data.size() - Off < Length)
            {
                return Error::NeedMore;
            }
            Header.Target.Host.assign(reinterpret_cast<const char*>(Data.data() + Off), Length);
            Off += Length;
            break;
        }
        default:
            return Error::BadMessage;
        }
        if (Data.size() - Off < 4)
        {
            return Error::NeedMore;
        }
        const auto Hash = detail::Fnv1a32(Data.first(Data.size() - 4));
        const auto Expected = static_cast<std::uint32_t>(Data[Data.size() - 4]) << 24 |
            static_cast<std::uint32_t>(Data[Data.size() - 3]) << 16 |
            static_cast<std::uint32_t>(Data[Data.size() - 2]) << 8 |
            static_cast<std::uint32_t>(Data[Data.size() - 1]);
        if (Hash != Expected)
        {
            return Error::BadAuth;
        }
        return Error::None;
    }

    Parser::Parser(const std::array<std::uint8_t, 16>& Uuid) : Uuid_(Uuid)
    {
    }

    auto Parser::Put(Net::const_buffer Buffer, std::error_code& Ec)
        -> std::size_t
    {
        Ec.clear();
        WaitingForBytes_ = false;
        if (Done_)
        {
            return Buf_.size();
        }
        const auto Data =
            std::span<const std::uint8_t>(static_cast<const std::uint8_t*>(Buffer.data()), Buffer.size());
        Buf_.insert(Buf_.end(), Data.begin(), Data.end());
        if (Buf_.size() < Required_)
        {
            Ec = make_error_code(Error::NeedMore);
            WaitingForBytes_ = true;
            return 0;
        }

        const auto CmdKey = CmdKeyFromUuid(Uuid_);
        const auto AuthId = std::span<const std::uint8_t>(Buf_).first(16);
        const auto Nonce8 = std::span<const std::uint8_t>(Buf_).subspan(34, 8);
        if (!LengthKnown_)
        {
            if (ValidateAuthId(CmdKey, std::span<const std::uint8_t, 16>(AuthId.data(), 16)) != Error::None)
            {
                Ec = make_error_code(Error::BadAuth);
                return 0;
            }
            const auto LenEnc = std::span<const std::uint8_t>(Buf_).subspan(16, 18);
            const auto LenKey = Kdf(CmdKey, KdfHeaderLenKey, AuthId, Nonce8);
            const auto LenIv = Kdf(CmdKey, KdfHeaderLenIv, AuthId, Nonce8);
            std::array<std::uint8_t, 16> LengthKey{};
            std::memcpy(LengthKey.data(), LenKey.data(), 16);
            std::array<std::uint8_t, 12> LengthIv{};
            std::memcpy(LengthIv.data(), LenIv.data(), 12);
            const auto LenPlain = detail::AesGcmOpen(detail::OpenInput{LengthKey, LengthIv, LenEnc, AuthId});
            if (LenPlain.size() != 2)
            {
                Ec = make_error_code(Error::BadAuth);
                return 0;
            }
            const auto Length = static_cast<std::size_t>(LenPlain[0]) << 8 | LenPlain[1];
            if (Length < 2U)
            {
                Ec = make_error_code(Error::BadMessage);
                return 0;
            }
            Required_ = 16U + 18U + 8U + Length + 16U;
            LengthKnown_ = true;
        }
        if (Buf_.size() < Required_)
        {
            Ec = make_error_code(Error::NeedMore);
            WaitingForBytes_ = true;
            return 0;
        }

        constexpr std::size_t BodyOffset = 16U + 18U + 8U;
        const auto HdrKey = Kdf(CmdKey, KdfHeaderKey, AuthId, Nonce8);
        const auto HdrIv = Kdf(CmdKey, KdfHeaderIv, AuthId, Nonce8);
        const auto Body = detail::AesGcmOpen(detail::OpenInput{
            std::span<const std::uint8_t>(HdrKey.data(), 16), std::span<const std::uint8_t>(HdrIv.data(), 12),
            std::span<const std::uint8_t>(Buf_).subspan(BodyOffset, Required_ - BodyOffset), AuthId});
        if (Body.empty())
        {
            Ec = make_error_code(Error::BadAuth);
            return 0;
        }
        RequestHeader RequestValue{};
        RequestMetaOut Metadata{};
        const auto ParseError = ParseRequestHeader(Body, RequestValue, Metadata);
        if (ParseError != Error::None)
        {
            Ec = make_error_code(ParseError);
            return 0;
        }

        Msg_.uuid = Uuid_;
        const auto VerifiedAuthId = std::span<const std::uint8_t>(Buf_).first(16);
        std::memcpy(Msg_.AuthId.data(), VerifiedAuthId.data(), Msg_.AuthId.size());
        Msg_.RequestNonce = Metadata.iv;
        Msg_.RequestKey = Metadata.key;
        Msg_.Cmd = static_cast<std::uint8_t>(RequestValue.Cmd);
        Msg_.dst = RequestValue.Target;
        Msg_.RespHeader = Metadata.v;
        Msg_.Option = RequestValue.opt;
        Done_ = true;
        return Buf_.size();
    }

    auto Parser::Reset()
        -> void
    {
        Buf_.clear();
        Msg_ = Message{};
        Required_ = 16U + 18U + 8U + 18U;
        LengthKnown_ = false;
        Done_ = false;
        WaitingForBytes_ = false;
    }

} // namespace Prism::Vmess
