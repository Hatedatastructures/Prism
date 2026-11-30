/** @file WebsocketCarrier.cpp @brief WebSocket server carrier adapter 实现。 */

#include <Prism/Composition/Recognition/Detail/CarrierRunners.hpp>
#include <Prism/Composition/Recognition/Detail/CarrierFailure.hpp>

#include <Prism/Protocols/Native/Native.hpp>
#include <Prism/Protocols/Ws/Ws.hpp>
#include <Prism/Transport/Encrypted.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <memory>
#include <optional>
#include <utility>

namespace Prism::Composition::Recognition
{
    namespace
    {
        struct WebsocketTlsSetup final
        {
            Prism::Fault::Failure Failure;
            std::optional<Prism::Ws::TlsCarrier> Carrier;
        };

        [[nodiscard]] auto PrepareWebsocketTls(std::shared_ptr<Prism::Transport::Encrypted> Carrier)
            -> Net::awaitable<WebsocketTlsSetup>
        {
            auto* Root = Carrier->NextLayer();
            auto Leaf = Root ? Root->DataPlaneLeaf() : nullptr;
            if (!Leaf) co_return WebsocketTlsSetup{{Prism::Fault::Code::NotSupported}, {}};
            auto Ticket = Carrier->Stream().TakeHandshaken();
            if (!Ticket) co_return WebsocketTlsSetup{Ticket.error(), {}};
            co_return WebsocketTlsSetup{{}, Prism::Ws::TlsCarrier{
                std::move(Carrier), std::move(*Ticket), std::move(Leaf)}};
        }
    }

    [[nodiscard]] auto RunWebsocketServerAccept(
        std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Ws::ServerOptions Config,
        Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::CarrierAcceptResult>
    {
        Core::CarrierAcceptResult Result;
        Result.Metadata.Carrier = "ws";
        auto Transport = std::move(Input.Inbound);
        auto Bytes = std::move(Input.Bytes);
        std::shared_ptr<Prism::Transport::Encrypted> TlsOwner;
        if (TlsContext)
        {
            auto Tls = co_await Prism::Native::Accept(
                Prism::Native::AcceptRequest{std::move(Transport), *TlsContext, Bytes});
            if (!Tls)
            {
                Detail::SetCarrierFailure(Result, Tls.error());
                co_return Result;
            }
            Result.Metadata.Sni = std::move(Tls->ServerName);
            Result.Metadata.Alpn = std::move(Tls->Alpn);
            Result.Metadata.TlsVersion = std::move(Tls->TlsVersion);
            Result.Metadata.EchAccepted = Tls->EchAccepted;
            Result.Metadata.NativeTlsEstablished = true;
            TlsOwner = std::move(Tls->Transport);
            Transport = TlsOwner;
        }
        Prism::Ws::Carrier Selected{std::move(Transport)};
        if (TlsOwner)
        {
            WebsocketTlsSetup Setup;
            try
            {
                Setup = co_await Net::co_spawn(TlsOwner->Stream().get_executor(),
                    PrepareWebsocketTls(TlsOwner), Net::use_awaitable);
            }
            catch (const boost::system::system_error& Error)
            {
                Setup.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (...)
            {
                Setup.Failure = {Prism::Fault::Code::IoError};
            }
            if (Setup.Failure.Failed() || !Setup.Carrier)
            {
                (void)TlsOwner->Close();
                (void)co_await TlsOwner->Activity()->Drain();
                Detail::SetCarrierFailure(Result, Setup.Failure.Failed() ? Setup.Failure :
                    Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
                co_return Result;
            }
            Selected = std::move(*Setup.Carrier);
        }
        auto Accepted = co_await Prism::Ws::Accept(
            Prism::Ws::AcceptOptions{std::move(Selected), std::move(Bytes), std::move(Config)});
        if (!Accepted)
        {
            Detail::SetCarrierFailure(Result, Accepted.error());
            co_return Result;
        }
        Result.Transport = std::move(Accepted->Connection);
        co_return Result;
    }

    [[nodiscard]] auto MakeWebsocketServerAccept(
        std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Ws::ServerOptions Config) -> CarrierAcceptFn
    {
        return [TlsContext = std::move(TlsContext), Config = std::move(Config)](
                   Core::CarrierAcceptInput Input)
            -> Net::awaitable<Core::CarrierAcceptResult>
        {
            return RunWebsocketServerAccept(TlsContext, Config, std::move(Input));
        };
    }
} // namespace Prism::Composition::Recognition
