/**
 * @file PacketSession.cpp
 * @brief Trojan 包目标转换实现。
 */
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Exchange.hpp>

#include <utility>

namespace Prism::Trojan::Detail
{

    auto DatagramWire::Validate() const noexcept
        -> Prism::Fault::Code
    {
        if (!Carrier_)
        {
            return Prism::Fault::Code::InvalidArgument;
        }
        return Prism::Fault::Code::Success;
    }

    auto DatagramWire::Executor() const
        -> Net::any_io_executor
    {
        return Carrier_->Executor();
    }

    auto DatagramWire::Receive(Prism::Protocols::DatagramPacket& Packet)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Prism::Trojan::Address Target;
        const auto Result = co_await Carrier_->AsyncReceiveFrom(Target, Packet.Payload);
        if (Result.Failure.Failed())
        {
            co_return std::unexpected(Result.Failure);
        }
        auto Value = Prism::Protocol::Common::ToNetworkTarget(Target);
        if (!Value)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        Packet.Target = std::move(*Value);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramWire::Send(const Udp::endpoint& Source, std::span<const std::uint8_t> Payload)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Type = Prism::Trojan::AddressType::Ipv6;
        if (Source.address().is_v4())
        {
            Type = Prism::Trojan::AddressType::Ipv4;
        }
        Prism::Trojan::Address Address{Type, Source.address().to_string(), Source.port()};
        const auto Result = co_await Carrier_->AsyncSendTo(Address, Payload);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramWire::TransportActivities() const
        -> std::vector<std::shared_ptr<Prism::Contract::TransportAction>>
    {
        return Prism::Protocols::CaptureDatagramTransportActivities(*Carrier_);
    }

    auto DatagramWire::Cancel() const
        -> Prism::IoTransport::ControlResult
    {
        return Carrier_->Cancel();
    }

    auto DatagramWire::Close() const
        -> Prism::IoTransport::ControlResult
    {
        return Carrier_->Close();
    }

    DatagramWire::DatagramWire(std::shared_ptr<Prism::Trojan::Dgram<>> Carrier) : Carrier_(std::move(Carrier))
    {
    }

} // namespace Prism::Trojan::Detail

namespace Prism::Trojan
{

    auto DatagramSession::Create(std::shared_ptr<Prism::Trojan::Dgram<>> Carrier, Options OptionsValue)
        -> std::expected<std::shared_ptr<DatagramSession>, Prism::Fault::Failure>
    {
        if (!Carrier)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Wire = Detail::DatagramWire(std::move(Carrier));
        return std::shared_ptr<DatagramSession>(
            new DatagramSession(std::move(Wire), std::move(OptionsValue)));
    }

    DatagramSession::DatagramSession(Detail::DatagramWire Wire, Options OptionsValue)
        : Relay(std::move(Wire), std::move(OptionsValue))
    {
    }

} // namespace Prism::Trojan
