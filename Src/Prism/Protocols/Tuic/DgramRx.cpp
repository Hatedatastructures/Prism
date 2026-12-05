/**
 * @file DgramRx.cpp
 * @brief TUIC 数据报 packet 接收实现。
 */
#include <Prism/Protocols/Tuic/DgramRx.hpp>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Protocols/Common/Address.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace Prism::Tuic::Detail
{
    DgramRx::DgramRx(SharedIoCarrier Upstream,
        const std::span<std::uint8_t> DatagramBuffer)
        : Upstream_(std::move(Upstream)), DatagramBuffer_(DatagramBuffer)
    {
    }

    auto DgramRx::Receive()
        -> Net::awaitable<ReceiveResult>
    {
        if (!Upstream_)
        {
            co_return ReceiveResult{std::unexpected(DatagramProtocolFailure(Error::NotOpen)), {}};
        }
        if (Upstream_->TransportType() == Prism::IoCarrier::Type::Udp)
        {
            co_return co_await ReceiveDatagram();
        }
        co_return co_await ReceiveStreamFrame();
    }

    auto DgramRx::ReceiveDatagram()
        -> Net::awaitable<ReceiveResult>
    {
        auto Datagram = DatagramBuffer_;
        if (Datagram.empty())
        {
            co_return ReceiveResult{
                std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::ResourceUnavailable}),
                {}};
        }
        const auto Part = co_await Upstream_->ReadSome(Prism::AsBytes(Datagram));
        std::optional<Prism::Fault::Failure> Terminal;
        if (Part.Failure.Failed())
        {
            Terminal.emplace(Part.Failure);
        }
        if (Part.Bytes > Datagram.size())
        {
            co_return ReceiveResult{
                std::unexpected(DatagramProtocolFailure(Error::BadLength)),
                [&]() -> std::optional<Prism::Fault::Failure>
                {
                    if (Terminal)
                    {
                        return Terminal;
                    }
                    return Prism::Fault::Failure{Prism::Fault::Code::IoError};
                }()};
        }
        if (Part.Bytes == 0U)
        {
            const auto Failure = [&]() -> Prism::Fault::Failure
            {
                if (Terminal)
                {
                    return *Terminal;
                }
                return DatagramProtocolFailure(Error::UnexpectedEof);
            }();
            co_return ReceiveResult{std::unexpected(Failure), {}};
        }

        Message Parsed{};
        const auto Received = Part.Bytes;
        std::size_t Consumed = 0;
        const auto ParseError = Parse(
            std::span<const std::uint8_t>(Datagram.data(), Received), Parsed, Consumed);
        if (ParseError != Error::None || (Parsed.Cmd != CmdPacket && Parsed.Cmd != CmdHeartbeat) ||
            Consumed != Received)
        {
            auto ReportedError = ParseError;
            if (ReportedError == Error::None)
            {
                ReportedError = Error::BadMessage;
            }
            co_return ReceiveResult{
                std::unexpected(DatagramProtocolFailure(ReportedError)),
                std::move(Terminal)};
        }
        co_return ReceiveResult{Packet{std::move(Parsed)}, std::move(Terminal)};
    }

    auto DgramRx::ReceiveStreamFrame()
        -> Net::awaitable<ReceiveResult>
    {
        std::array<std::uint8_t, 10> Head{};
        auto ReadResult = co_await ReadExact(std::span<std::uint8_t>(Head));
        if (ReadResult.Bytes != Head.size() || ReadResult.Failure.Failed())
        {
            co_return ReceiveResult{
                std::unexpected(ReadFailure(ReadResult)), PendingTerminal_};
        }
        if (Head[0] != ProtocolVersion || Head[1] != CmdPacket)
        {
            co_return ReceiveResult{
                std::unexpected(DatagramProtocolFailure(Error::BadMessage)), PendingTerminal_};
        }

        Message Parsed{};
        Parsed.Cmd = Head[1];
        Parsed.AssocId = static_cast<std::uint16_t>(Head[2]) << 8U | Head[3];
        Parsed.PktId = static_cast<std::uint16_t>(Head[4]) << 8U | Head[5];
        Parsed.FragTotal = Head[6];
        Parsed.FragId = Head[7];
        Parsed.Size = static_cast<std::uint16_t>(Head[8]) << 8U | Head[9];
        if (Parsed.FragTotal == 0U || Parsed.FragId >= Parsed.FragTotal)
        {
            co_return ReceiveResult{
                std::unexpected(DatagramProtocolFailure(Error::BadMessage)), PendingTerminal_};
        }

        std::optional<Prism::Fault::Failure> Terminal;
        const auto AddressFailure = co_await ReadAddress(Parsed, Terminal);
        if (AddressFailure.Failed())
        {
            if (!Terminal)
            {
                Terminal = PendingTerminal_;
            }
            co_return ReceiveResult{
                std::unexpected(AddressFailure), std::move(Terminal)};
        }
        if (Parsed.Size != 0U)
        {
            Parsed.payload.resize(Parsed.Size);
            ReadResult = co_await ReadExact(std::span<std::uint8_t>(
                reinterpret_cast<std::uint8_t*>(Parsed.payload.data()), Parsed.payload.size()));
            if (ReadResult.Bytes != Parsed.payload.size())
            {
                co_return ReceiveResult{std::unexpected(ReadFailure(ReadResult)), PendingTerminal_};
            }
            if (ReadResult.Failure.Failed())
            {
                Terminal = ReadResult.Failure;
            }
        }
        if (!Terminal)
        {
            Terminal = PendingTerminal_;
        }
        co_return ReceiveResult{Packet{std::move(Parsed)}, std::move(Terminal)};
    }

    auto DgramRx::ReadAddress(
        Message& Parsed,
        std::optional<Prism::Fault::Failure>& Terminal)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        std::array<std::uint8_t, 1> Atyp{};
        auto ReadResult = co_await ReadExact(std::span<std::uint8_t>(Atyp));
        if (PendingTerminal_)
        {
            Terminal = PendingTerminal_;
        }
        if (ReadResult.Bytes != Atyp.size())
        {
            co_return ReadFailure(ReadResult);
        }
        if (ReadResult.Failure.Failed())
        {
            co_return ReadFailure(ReadResult);
        }
        Parsed.dst.Type = static_cast<AddressType>(Atyp[0]);
        if (Parsed.dst.Type == AddressType::None)
        {
            if (Parsed.FragId == 0U)
            {
                co_return DatagramProtocolFailure(Error::BadMessage);
            }
            if (PendingTerminal_ && Parsed.Size != 0U)
            {
                co_return *PendingTerminal_;
            }
            co_return Prism::Fault::Failure{};
        }
        if (Parsed.FragId != 0U)
        {
            co_return DatagramProtocolFailure(Error::BadMessage);
        }
        if (Parsed.dst.Type != AddressType::Ipv4 &&
            Parsed.dst.Type != AddressType::Ipv6 &&
            Parsed.dst.Type != AddressType::Domain)
        {
            co_return DatagramProtocolFailure(Error::BadMessage);
        }
        if (PendingTerminal_)
        {
            co_return *PendingTerminal_;
        }

        std::optional<Prism::Fault::Failure> AddressFailure;
        const auto AddressError = co_await ReadAddressBody(
            Parsed.dst, AddressFailure);
        if (AddressFailure)
        {
            Terminal = AddressFailure;
            co_return *AddressFailure;
        }
        if (AddressError != Error::None)
        {
            co_return DatagramProtocolFailure(AddressError);
        }
        std::array<std::uint8_t, 2> Port{};
        ReadResult = co_await ReadExact(std::span<std::uint8_t>(Port));
        if (PendingTerminal_)
        {
            Terminal = PendingTerminal_;
        }
        if (ReadResult.Bytes != Port.size())
        {
            co_return ReadFailure(ReadResult);
        }
        if (ReadResult.Failure.Failed())
        {
            co_return ReadFailure(ReadResult);
        }
        if (PendingTerminal_ && Parsed.Size != 0U)
        {
            co_return *PendingTerminal_;
        }
        Parsed.dst.Port = static_cast<std::uint16_t>(Port[0]) << 8U | Port[1];
        co_return Prism::Fault::Failure{};
    }

    auto DgramRx::ReadExact(std::span<std::uint8_t> Dst)
        -> Net::awaitable<Prism::IoResult>
    {
        Prism::IoResult Result{};
        if (PendingTerminal_)
        {
            co_return Prism::IoResult{0U, *PendingTerminal_};
        }
        if (!Upstream_)
        {
            Result.Failure = {Prism::Fault::Code::IoError};
            co_return Result;
        }
        const auto CompletionExecutor = co_await Net::this_coro::executor;
        while (Result.Bytes < Dst.size())
        {
            const auto Remaining = Dst.size() - Result.Bytes;
            const auto Part = co_await Upstream_->ReadSome(
                Prism::AsBytes(Dst.subspan(Result.Bytes)));
            co_await Net::post(CompletionExecutor, Net::use_awaitable);
            if (Part.Bytes > Remaining)
            {
                Result.Failure =
                    Prism::Fault::Failure{Prism::Fault::Code::IoError,
                        Part.Failure.Native};
                PendingTerminal_ = Result.Failure;
                co_return Result;
            }
            Result.Bytes += Part.Bytes;
            Result.Failure = Part.Failure;
            if (Result.Failure.Failed())
            {
                PendingTerminal_ = Result.Failure;
                if (Result.Bytes == Dst.size())
                {
                    Result.Failure = {};
                }
                co_return Result;
            }
            if (Part.Bytes == 0U)
            {
                Result.Failure = {Prism::Fault::Code::WouldBlock};
                co_return Result;
            }
        }
        co_return Result;
    }

    auto DgramRx::ReadAddressBody(
        Address& AddressValue,
        std::optional<Prism::Fault::Failure>& ReadFailure)
        -> Net::awaitable<Error>
    {
        return Prism::Protocol::Common::ReadAddressBody(
            AddressValue,
            [this, &ReadFailure](std::span<std::uint8_t> Buffer) -> Net::awaitable<bool>
            {
                const auto Result = co_await ReadExact(Buffer);
                if (Result.Failure.Failed())
                {
                    ReadFailure = Result.Failure;
                }
                co_return Result.Failure.Failed() ||
                    Result.Bytes != Buffer.size();
            });
    }

    auto DgramRx::ReadFailure(
        const Prism::IoResult& ReadResult) noexcept
        -> Prism::Fault::Failure
    {
        if (ReadResult.Failure.Failed())
        {
            return ReadResult.Failure;
        }
        return DatagramProtocolFailure(Error::UnexpectedEof);
    }
} // namespace Prism::Tuic::Detail
