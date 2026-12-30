/**
 * @file Vless.cpp
 * @brief VLESS 连接工厂握手实现。
 */
#include <Prism/Protocols/Common/ClientConnect.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Vless
{

    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        const auto Uuid = Params.Config.uuid;
        const auto Target = std::move(Params.Target);
        const auto Cmd = Params.Cmd;
        co_return co_await Prism::Protocol::Common::ConnectWithAdmission<Conn<>>(std::move(Params.Upstream),
            [&Uuid](SharedIoTransport Stream)
            { return std::make_shared<Conn<>>(std::move(Stream), Uuid); },
            [&Target, Cmd](Conn<>& Connection) { return Connection.WriteHandshake(Target, Cmd); });
    }

    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::NotOpen));
        }
        auto C = std::make_shared<Conn<>>(std::move(Upstream), Config.uuid, Config.AuthenticatorOwner);
        // 流承载 UDP 的数据面由 UdpTunnel 按传输类型进行能力校验；
        // 握手阶段仍需保留命令信息，避免把不安全的裸流帧当作已建立会话。
        auto Handshake = co_await C->ReadHandshake(true, Config.EnableUdp, true);
        if (!Handshake)
        {
            co_return std::unexpected(Handshake.error());
        }
        co_return AcceptedConnection{std::move(*Handshake), SharedConn(std::move(C))};
    }

} // namespace Prism::Vless
