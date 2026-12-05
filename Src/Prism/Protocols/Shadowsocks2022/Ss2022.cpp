/** @file Ss2022.cpp @brief SS2022 协议工厂实现。 */
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>

#include "Detail/Accept.hpp"

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/Utility/Crypto/Base64.hpp>

#include <cstring>
#include <exception>
#include <memory>
#include <utility>

namespace Prism::Shadowsocks2022
{
    [[nodiscard]] auto DecodePsk(std::string_view Password)
        -> std::optional<std::array<std::uint8_t, 16>>
    {
        const auto Decoded = Prism::Crypto::Base64Decode(Password);
        if (Decoded.size() != 16)
        {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16> Psk{};
        std::memcpy(Psk.data(), Decoded.data(), Psk.size());
        return Psk;
    }

    [[nodiscard]] auto Connect(SharedIoCarrier Upstream, const ClientConfig& Config, const Address& Target)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Upstream);
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        auto Admission = std::move(*Prepared);
        std::shared_ptr<Conn<>> Connection;
        std::optional<Prism::Fault::Failure> CreationFailure;
        try
        {
            Connection =
                std::make_shared<Conn<>>(ConnOpts{.Executor = Upstream->Executor(), .Psk = Config.Psk});
        }
        catch (...)
        {
            CreationFailure = Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
        }
        if (CreationFailure)
        {
            co_return std::unexpected(co_await Admission.Retire(*CreationFailure));
        }
        auto Handshake = Prism::Fault::Failure{};
        try
        {
            Handshake = co_await Connection->WriteHandshake(Upstream, Target);
        }
        catch (...)
        {
            Handshake = Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
        }
        if (Handshake.Failed())
        {
            co_return std::unexpected(co_await Admission.Retire(Handshake));
        }
        Admission.Release();
        co_return SharedConn(std::move(Connection));
    }

    namespace Detail
    {
        [[nodiscard]] auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config,
                                  AcceptFailurePolicy FailurePolicy)
            -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
        {
            if (!Upstream)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            std::shared_ptr<Conn<>> Connection;
            try
            {
                Connection =
                    std::make_shared<Conn<>>(ConnOpts{.Executor = Upstream->Executor(),
                                                         .Psk = Config.Psk,
                                                         .TimeWindow = Config.TimeWindow,
                                                         .AuthenticatorOwner = Config.Authenticator});
            }
            catch (...)
            {
                co_return std::unexpected(
                    Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
            }
            std::expected<Message, Prism::Fault::Failure> Handshake{
                std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError})};
            try
            {
                Handshake = co_await Connection->ReadHandshake(std::move(Upstream));
            }
            catch (...)
            {
                Handshake = std::unexpected(
                    Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
            }
            if (!Handshake)
            {
                if (FailurePolicy == AcceptFailurePolicy::CloseUpstream)
                {
                    (void)Connection->Close();
                }
                co_return std::unexpected(Handshake.error());
            }
            co_return AcceptedConnection{std::move(*Handshake), SharedConn(std::move(Connection))};
        }
    } // namespace Detail

    [[nodiscard]] auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
    {
        co_return co_await Detail::Accept(std::move(Upstream), Config,
                                          Detail::AcceptFailurePolicy::CloseUpstream);
    }

} // namespace Prism::Shadowsocks2022
