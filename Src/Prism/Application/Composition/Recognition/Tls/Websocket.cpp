/** @file Websocket.cpp @brief WebSocket server 传输 adapter 实现。 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>
#include <Prism/Protocols/Transport/WebSocket.hpp>

#include <memory>
#include <utility>

namespace Prism::Composition::Recognition
{
    [[nodiscard]] auto RunWebsocketServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Ws::ServerOptions Config, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "ws";
        Prism::Ws::Carrier Carrier;
        if (TlsContext)
        {
            auto Tls = co_await Prism::Native::Accept(
                Prism::Native::AcceptRequest{std::move(Input.Inbound), *TlsContext});
            if (!Tls)
            {
                Detail::SetTransportFailure(Result, Tls.error());
                co_return Result;
            }
            Result.Metadata.Sni = std::move(Tls->ServerName);
            Result.Metadata.Alpn = std::move(Tls->Alpn);
            Result.Metadata.TlsVersion = std::move(Tls->TlsVersion);
            Result.Metadata.EchAccepted = Tls->EchAccepted;
            Result.Metadata.NativeTlsEstablished = true;
            Carrier = std::move(Tls->Transport);
        }
        else
            Carrier = std::move(Input.Inbound);
        auto Accepted = co_await Prism::Ws::Accept(
            Prism::Ws::AcceptOptions{std::move(Carrier), std::move(Input.Bytes), std::move(Config)});
        if (!Accepted)
        {
            Detail::SetTransportFailure(Result, Accepted.error());
            co_return Result;
        }
        Result.Transport = std::move(Accepted->Connection);
        co_return Result;
    }

    [[nodiscard]] auto MakeWebsocketServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Ws::ServerOptions Config)
        -> CarrierAcceptFn
    {
        return [TlsContext = std::move(TlsContext), Config = std::move(Config)](
                   Core::CarrierAcceptInput Input) -> Net::awaitable<Core::TransportAcceptResult>
        { return RunWebsocketServerAccept(TlsContext, Config, std::move(Input)); };
    }
} // namespace Prism::Composition::Recognition
