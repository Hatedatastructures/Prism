/**
 * @file HandshakeRead.hpp
 * @brief SOCKS5 握手消息读取方法的模板定义。
 */
#pragma once

#include <Prism/Protocols/Proxy/Socks5/Session/Handshake.hpp>

namespace Prism::Socks5
{
    template <Prism::Memory::Restrict Memory>
    auto ConnHs<Memory>::ReadGreeting(ConnIo& Transport)
        -> Net::awaitable<std::expected<Greeting, Prism::Fault::Failure>>
    {
        std::array<std::uint8_t, 2> Head{};
        if (!Transport.TryTakeBuffered(Head))
        {
            const auto HeadRead = co_await Transport.ReadExact(Head);
            if (HeadRead.Failure.Failed())
                co_return std::unexpected(HeadRead.Failure);
            if (HeadRead.Bytes != Head.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        }
        if (Head[0] != Version)
            co_return std::unexpected(ProtocolFailure(Error::BadMagic));
        Greeting Output;
        Output.Methods.resize(Head[1]);
        if (!Transport.TryTakeBuffered(Output.Methods))
        {
            const auto MethodsRead = co_await Transport.ReadExact(Output.Methods);
            if (MethodsRead.Failure.Failed())
                co_return std::unexpected(MethodsRead.Failure);
            if (MethodsRead.Bytes != Output.Methods.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        }
        co_return Output;
    }

    template <Prism::Memory::Restrict Memory>
    auto ConnHs<Memory>::ReadRequest(ConnIo& Transport)
        -> Net::awaitable<std::expected<Request, Prism::Fault::Failure>>
    {
        std::array<std::uint8_t, 4> Head{};
        if (!Transport.TryTakeBuffered(Head))
        {
            const auto HeadRead = co_await Transport.ReadExact(Head);
            if (HeadRead.Failure.Failed())
                co_return std::unexpected(HeadRead.Failure);
            if (HeadRead.Bytes != Head.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        }
        if (Head[0] != Version)
            co_return std::unexpected(ProtocolFailure(Error::BadMagic));
        Request Output;
        Output.Cmd = static_cast<Command>(Head[1]);
        if (Output.Cmd != Command::Connect && Output.Cmd != Command::UdpAssociate)
            co_return std::unexpected(ProtocolFailure(Error::Unsupported));
        if (Head[2] != 0U)
            co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        Output.Target.Type = static_cast<AddressType>(Head[3]);
        std::size_t HostBytes = 0;
        if (Output.Target.Type == AddressType::Ipv4)
        {
            HostBytes = 4;
        }
        else if (Output.Target.Type == AddressType::Ipv6)
        {
            HostBytes = 16;
        }
        else if (Output.Target.Type == AddressType::Domain)
        {
            std::array<std::uint8_t, 1> Length{};
            if (!Transport.TryTakeBuffered(Length))
            {
                const auto LengthRead = co_await Transport.ReadExact(Length);
                if (LengthRead.Failure.Failed())
                    co_return std::unexpected(LengthRead.Failure);
                if (LengthRead.Bytes != Length.size())
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            }
            if (Length[0] == 0U)
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            HostBytes = Length[0];
        }
        else
        {
            co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        }
        std::array<std::uint8_t, 255U + 2U> Wire;
        auto Body = std::span(Wire).first(HostBytes + 2U);
        if (!Transport.TryTakeBuffered(Body))
        {
            const auto BodyRead = co_await Transport.ReadExact(Body);
            if (BodyRead.Failure.Failed())
                co_return std::unexpected(BodyRead.Failure);
            if (BodyRead.Bytes != Body.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
        }
        if (Output.Target.Type == AddressType::Ipv4)
        {
            Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Wire.data(), 4U),
                Output.Target.Host);
        }
        else
        {
            Output.Target.Host.assign(reinterpret_cast<const char*>(Wire.data()), HostBytes);
        }
        Output.Target.Port = static_cast<std::uint16_t>(Wire[HostBytes]) << 8 | Wire[HostBytes + 1U];
        co_return Output;
    }
} // namespace Prism::Socks5
