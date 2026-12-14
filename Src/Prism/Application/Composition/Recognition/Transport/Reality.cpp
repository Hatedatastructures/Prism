/** @file Reality.cpp @brief Reality server 传输 adapter 实现。 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Network/HostText.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Reality.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Composition::Recognition
{
    namespace
    {
        [[nodiscard]] auto ParseRealityPort(const std::string_view Value) noexcept
            -> std::optional<std::uint16_t>
        {
            std::uint32_t Port = 0;
            const auto [End, Error] = std::from_chars(Value.data(), Value.data() + Value.size(), Port);
            if (Value.empty() || Error != std::errc{} || End != Value.data() + Value.size() || Port == 0U ||
                Port > 65535U)
            {
                return std::nullopt;
            }
            return static_cast<std::uint16_t>(Port);
        }

        [[nodiscard]] auto ParseRealityTarget(const std::string_view Value)
            -> std::optional<Prism::Network::Target>
        {
            std::string_view HostText;
            std::string_view PortText;
            if (!Value.empty() && Value.front() == '[')
            {
                const auto Close = Value.find(']');
                if (Close == std::string_view::npos || Close + 2U > Value.size() ||
                    Value[Close + 1U] != ':')
                {
                    return std::nullopt;
                }
                HostText = Value.substr(1U, Close - 1U);
                PortText = Value.substr(Close + 2U);
            }
            else
            {
                const auto Colon = Value.rfind(':');
                if (Colon == std::string_view::npos || Colon == 0U || Colon + 1U >= Value.size() ||
                    Value.find(':') != Colon)
                {
                    return std::nullopt;
                }
                HostText = Value.substr(0, Colon);
                PortText = Value.substr(Colon + 1U);
            }
            const auto Port = ParseRealityPort(PortText);
            if (HostText.empty() || !Port)
            {
                return std::nullopt;
            }
            auto Host = Prism::Network::ParseHost(HostText);
            if (!Host)
            {
                return std::nullopt;
            }
            return Prism::Network::Target{std::move(*Host), *Port};
        }

        [[nodiscard]] auto WrapDialedStream(Prism::Network::DialStream Dialed)
            -> Prism::SharedIoTransport
        {
            if (auto* Carrier = std::get_if<Prism::SharedIoTransport>(&Dialed))
            {
                return std::move(*Carrier);
            }
            auto& Socket = std::get<Net::ip::tcp::socket>(Dialed);
            return std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        }

        [[nodiscard]] auto DialFallbackTarget(Prism::Network::DialStreamFn Dial, Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            auto Dialed = co_await Dial(Target);
            if (!Dialed)
            {
                co_return std::unexpected(Dialed.error());
            }
            co_return WrapDialedStream(std::move(*Dialed));
        }

        [[nodiscard]] auto MakeRealityFallbackDial(const RealityFallbackOptions& Fallback)
            -> Prism::Reality::FallbackDialFn
        {
            const auto Target = ParseRealityTarget(Fallback.HandshakeTarget);
            if (!Target || !Fallback.Dial)
            {
                return {};
            }
            return [Dial = Fallback.Dial, Target = *Target]()
                       -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
            { co_return co_await DialFallbackTarget(Dial, Target); };
        }
    } // namespace

    [[nodiscard]] auto RejectRealityAccept(Prism::SharedIoTransport Inbound, Prism::Fault::Failure Cause)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "reality";
        const auto Failure = co_await Detail::RetireTransportInput(std::move(Inbound), Cause);
        Detail::SetTransportFailure(Result, Failure);
        co_return Result;
    }

    [[nodiscard]] auto RunRealityServerAccept(Prism::Reality::PreparedConfig Config,
        std::optional<RealityFallbackOptions> Fallback, Core::CarrierAcceptPreparedInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        const auto Features =
            std::static_pointer_cast<const Core::ClientHelloFeatures>(std::move(Input.PreparedState));
        if (!Input.Inbound || !Features || !Features->HasX25519 || Features->RawMessage.empty() ||
            Features->RawRecord.empty() || Features->ConsumedBytes != Features->RawRecord.size() ||
            Config.ShortIds.empty())
        {
            co_return co_await RejectRealityAccept(std::move(Input.Inbound),
                Detail::FailureFromProtocolError(Prism::Error::ProtocolError));
        }

        std::vector<std::byte> ClientHello(Features->ConsumedBytes);
        std::size_t Offset = 0;
        while (Offset < ClientHello.size())
        {
            const auto Part = co_await Prism::Protocol::Common::ReadExactIo(Input.Inbound,
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(ClientHello.data() + Offset),
                    ClientHello.size() - Offset));
            const auto Read = Part.Bytes;
            if (Part.Failure.Failed())
            {
                co_return co_await RejectRealityAccept(std::move(Input.Inbound), Part.Failure);
            }
            Offset += Read;
        }
        const auto ExpectedRecord = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(Features->RawRecord.data()), Features->RawRecord.size());
        if (!std::equal(ClientHello.begin(), ClientHello.end(), ExpectedRecord.begin(), ExpectedRecord.end()))
        {
            co_return co_await RejectRealityAccept(std::move(Input.Inbound),
                Detail::FailureFromProtocolError(Prism::Error::BadMessage));
        }

        Prism::Reality::PreparedRequest Prepared{Input.Inbound, std::move(Config),
            std::span<const std::uint8_t>(Features->Random),
            std::span<const std::uint8_t>(Features->SessionId),
            std::span<const std::uint8_t>(Features->X25519Key),
            std::span<const std::uint8_t>(Features->RawMessage), Features->ServerName};
        const auto Verified = Prism::Reality::VerifyPrepared(Prepared);
        if (!Verified)
        {
            if (Fallback)
            {
                if (auto Dial = MakeRealityFallbackDial(*Fallback))
                {
                    Core::TransportAcceptResult Result;
                    Result.Metadata.Carrier = "reality";
                    const auto Failure = co_await Prism::Reality::RunFallback(Prism::Reality::FallbackRequest{
                        std::move(Input.Inbound), std::move(Dial), Features->RawRecord, Verified.error()});
                    Detail::SetTransportFailure(Result, Failure);
                    co_return Result;
                }
            }
            co_return co_await RejectRealityAccept(std::move(Input.Inbound), Verified.error());
        }

        auto Accepted = co_await Prism::Reality::AcceptPrepared(std::move(Prepared), *Verified);
        if (!Accepted)
        {
            Core::TransportAcceptResult Result;
            Result.Metadata.Carrier = "reality";
            Detail::SetTransportFailure(Result, Accepted.error());
            co_return Result;
        }

        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "reality";
        Result.Transport = std::move(*Accepted);
        co_return Result;
    }

    [[nodiscard]] auto MakeRealityServerAccept(Prism::Reality::PreparedConfig Config,
        std::optional<RealityFallbackOptions> Fallback)
        -> CarrierAcceptPreparedFn
    {
        return [Config = std::move(Config), Fallback = std::move(Fallback)](
                   Core::CarrierAcceptPreparedInput Input) -> Net::awaitable<Core::TransportAcceptResult>
        { co_return co_await RunRealityServerAccept(Config, Fallback, std::move(Input)); };
    }
} // namespace Prism::Composition::Recognition
