/**
 * @file Trojan.cpp
 * @brief Trojan 连接工厂握手实现。
 */
#include <Prism/Protocols/Common/ClientConnect.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Trojan
{

    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        auto Password = std::move(Params.Config.Password);
        const auto Target = std::move(Params.Target);
        const auto Cmd = Params.Cmd;
        co_return co_await Prism::Protocol::Common::ConnectWithAdmission<Conn<>>(std::move(Params.Upstream),
            [&Password](SharedIoTransport Stream)
            { return std::make_shared<Conn<>>(std::move(Stream), Password); },
            [&Target, Cmd](Conn<>& Connection) { return Connection.WriteHandshake(Target, Cmd); });
    }

    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::NotOpen));
        }
        auto C = std::make_shared<Conn<>>(std::move(Upstream), Config.Password, Config.AuthenticatorOwner);
        auto Handshake = co_await C->ReadHandshake(Config.EnableTcp, Config.EnableUdp, Config.EnableMux);
        if (!Handshake)
        {
            co_return std::unexpected(Handshake.error());
        }
        co_return AcceptedConnection{std::move(*Handshake), SharedConn(std::move(C))};
    }

} // namespace Prism::Trojan
