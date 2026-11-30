/** @file QuicFixture.hpp @brief 实际 Native 工厂测试的拥有材料与单用途网络测试服务。 */
#pragma once
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Net/DomainName.hpp>
#include <Prism/Net/Host.hpp>

#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <string>
#include <system_error>
#include <TestSupport/Prism/QuicFactory.hpp>
#include <utility>
#include <variant>

#include "CatalogFixture.hpp"
namespace ProviderTesting
{
    class StreamPort final : public Prism::Contract::StreamEgress
    {
    public:
        auto Connect(Prism::Network::Target) -> boost::asio::awaitable<
            std::expected<Prism::SharedTransmission, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
    };
    class RelayPort final : public Prism::Contract::StreamRelay
    {
    public:
        auto Run(Prism::Contract::StreamRelayRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            std::expected<void, Prism::Fault::Failure> Result;
            if (Request.Inbound)
                Result = Request.Inbound->Close();
            if (Request.Outbound)
            {
                auto Closed = Request.Outbound->Close();
                if (!Closed && Result)
                    Result = Closed;
            }
            co_return Result;
        }
    };
    class AssociationPort final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        AssociationPort() : Factory_(nullptr)
        {
        }
        auto Open(boost::asio::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override
        {
            return Factory_.Open(std::move(Executor), Limits);
        }
        auto Resolve(Prism::Network::Target Target) -> boost::asio::awaitable<
            std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            if (Target.Port == 0 || Target.Host.Empty())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            if (const auto Literal = Prism::Network::IpAddress(Target.Host))
                co_return boost::asio::ip::udp::endpoint(*Literal, Target.Port);
            const auto* Domain = std::get_if<Prism::Network::DomainName>(&Target.Host.Get());
            if (!Domain)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress});
            boost::asio::ip::udp::resolver Resolver(co_await boost::asio::this_coro::executor);
            boost::system::error_code Error;
            const auto Results = co_await Resolver.async_resolve(std::string(Domain->View()),
                std::to_string(Target.Port), boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            if (Results.empty())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
            co_return Results.begin()->endpoint();
        }

    private:
        Prism::Network::DatagramAssociationFactory Factory_;
    };
    class QuicFixture final
    {
    public:
        boost::asio::io_context Io;
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        std::shared_ptr<Prism::Testing::ProviderAccounts> Accounts =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("quic-test-token"));
        std::shared_ptr<boost::asio::ip::udp::socket> Socket = std::make_shared<boost::asio::ip::udp::socket>(
            Io, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        std::shared_ptr<boost::asio::ssl::context> Tls =
            std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender =
            Prism::Testing::Quic::MakeSender(Socket);
        auto Input(std::string Family) -> P::Preparation
        {
            Prism::Contract::ProtocolConfiguration Protocol{"quic-instance", Family, Family, {}, {}};
            Protocol.Quic.emplace();
            Protocol.Quic->Uuid = "00112233-4455-6677-8899-aabbccddeeff";
            return {Pin, UseState,
                {{Protocol, false, false, {Pin, Accounts->Credentials, Accounts->Authenticator}}}, {}};
        }
        auto Services() -> P::BindingServices
        {
            auto Result = P::BindingServices{Io.get_executor(), {}, {}, {}};
            Result.Quic.Listener.Executor = Io.get_executor();
            Result.Quic.Listener.ProtocolExecutor = Io.get_executor();
            Result.Quic.Listener.Socket = Socket;
            Result.Quic.Listener.Tls = Tls;
            Result.Quic.Listener.Sender = Sender;
            Result.Quic.Streams = std::make_shared<StreamPort>();
            Result.Quic.Relay = std::make_shared<RelayPort>();
            Result.Http3 = std::make_shared<Prism::Http3::ServerFactory>();
            Result.Quic.Associations = std::make_shared<AssociationPort>();
            return Result;
        }
    };
} // namespace ProviderTesting
