/** @file Reality.cpp @brief Reality server 传输 adapter 实现。 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Network/HostText.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Reality.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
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

        [[nodiscard]] auto PumpFallbackDirection(Prism::SharedIoTransport Source,
            Prism::SharedIoTransport Sink, std::shared_ptr<std::optional<Prism::Fault::Failure>> FirstError)
            -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 16384> Buffer{};
            while (Source && Sink)
            {
                const auto Read = co_await Source->ReadSome(
                    std::as_writable_bytes(std::span<std::uint8_t>(Buffer)));
                if (Read.Bytes > 0U)
                {
                    const auto Written = co_await Prism::Protocol::Common::WriteAllIo(Sink,
                        std::span<const std::uint8_t>(Buffer.data(), Read.Bytes));
                    if (Written.Failure.Failed())
                    {
                        if (FirstError && !FirstError->has_value())
                        {
                            *FirstError = Written.Failure;
                        }
                        (void)Source->Cancel();
                        (void)Sink->Cancel();
                        co_return;
                    }
                }
                if (Read.Failure.Failed())
                {
                    if (Read.Failure.Code == Prism::Fault::Code::Eof)
                    {
                        (void)co_await Sink->WriteShutdown();
                    }
                    else
                    {
                        if (FirstError && !FirstError->has_value())
                        {
                            *FirstError = Read.Failure;
                        }
                        (void)Source->Cancel();
                        (void)Sink->Cancel();
                    }
                    co_return;
                }
            }
        }

        auto CancelFallbackTransports(const std::weak_ptr<Prism::IoTransport>& WeakIn,
            const std::weak_ptr<Prism::IoTransport>& WeakOut) noexcept
            -> void
        {
            if (const auto LockedIn = WeakIn.lock())
            {
                (void)LockedIn->Cancel();
            }
            if (const auto LockedOut = WeakOut.lock())
            {
                (void)LockedOut->Cancel();
            }
        }

        struct RealityFallbackContext final
        {
            Prism::SharedIoTransport Inbound;
            RealityFallbackOptions Fallback;
            std::vector<std::uint8_t> ClientHelloRecord;
            Prism::Fault::Failure Cause{};
        };

        [[nodiscard]] auto RelayRealityFallback(RealityFallbackContext Context)
            -> Net::awaitable<Core::TransportAcceptResult>
        {
            auto& Inbound = Context.Inbound;
            const auto& Fallback = Context.Fallback;
            const auto& ClientHelloRecord = Context.ClientHelloRecord;
            auto FailureCause = Context.Cause;
            const auto Target = ParseRealityTarget(Fallback.HandshakeTarget);
            if (!Target || !Fallback.Dial || ClientHelloRecord.empty())
            {
                co_return co_await RejectRealityAccept(std::move(Inbound), FailureCause);
            }

            const auto Executor = co_await Net::this_coro::executor;
            const auto Expiry = std::chrono::steady_clock::now() + std::chrono::seconds{15};
            bool DialTimedOut = false;
            Net::steady_timer DialDeadline(Executor);
            DialDeadline.expires_at(Expiry);
            auto WaitDialDeadline = [&]() -> Net::awaitable<void>
            {
                boost::system::error_code Ignored;
                co_await DialDeadline.async_wait(Net::redirect_error(Net::use_awaitable, Ignored));
                if (!Ignored)
                {
                    DialTimedOut = true;
                }
            };
            using Net::experimental::awaitable_operators::operator||;
            auto DialOutcome = co_await (Fallback.Dial(*Target) || WaitDialDeadline());
            DialDeadline.cancel();
            if (DialTimedOut || DialOutcome.index() != 0U)
            {
                co_return co_await RejectRealityAccept(
                    std::move(Inbound), Prism::Fault::Failure{Prism::Fault::Code::Timeout});
            }
            auto& Dialed = std::get<0>(DialOutcome);
            if (!Dialed)
            {
                co_return co_await RejectRealityAccept(std::move(Inbound), Dialed.error());
            }
            auto Outbound = WrapDialedStream(std::move(*Dialed));
            if (!Outbound)
            {
                co_return co_await RejectRealityAccept(
                    std::move(Inbound), Prism::Fault::Failure{Prism::Fault::Code::GenericError});
            }

            const auto TimedOut = std::make_shared<bool>(false);
            const auto FirstError = std::make_shared<std::optional<Prism::Fault::Failure>>();
            Net::steady_timer Deadline(Executor);
            Deadline.expires_at(Expiry);
            Deadline.async_wait(
                [WeakIn = std::weak_ptr<Prism::IoTransport>(Inbound),
                    WeakOut = std::weak_ptr<Prism::IoTransport>(Outbound),
                    TimedOut](const boost::system::error_code& Error)
                {
                    if (!Error)
                    {
                        *TimedOut = true;
                    }
                    CancelFallbackTransports(WeakIn, WeakOut);
                });

            const auto InitialWrite = co_await Prism::Protocol::Common::WriteAllIo(Outbound, ClientHelloRecord);
            if (InitialWrite.Failure.Failed())
            {
                if (*TimedOut)
                {
                    FailureCause = Prism::Fault::Failure{Prism::Fault::Code::Timeout};
                }
                else
                {
                    FailureCause = InitialWrite.Failure;
                }
            }
            else
            {
                using Net::experimental::awaitable_operators::operator&&;
                co_await (PumpFallbackDirection(Inbound, Outbound, FirstError) &&
                    PumpFallbackDirection(Outbound, Inbound, FirstError));
                if (*TimedOut)
                {
                    FailureCause = Prism::Fault::Failure{Prism::Fault::Code::Timeout};
                }
                else if (FirstError->has_value())
                {
                    FailureCause = **FirstError;
                }
            }
            Deadline.cancel();
            (void)co_await Detail::RetireTransportInput(std::move(Outbound), FailureCause);
            co_return co_await RejectRealityAccept(std::move(Inbound), FailureCause);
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
            if (Fallback && Fallback->Dial && !Fallback->HandshakeTarget.empty())
            {
                co_return co_await RelayRealityFallback(RealityFallbackContext{
                    std::move(Input.Inbound), *Fallback, Features->RawRecord, Verified.error()});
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
