/** @file NativeTls.cpp @brief strict Native TLS server 传输 adapter 实现。 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>

#include <memory>
#include <utility>

namespace Prism::Composition::Recognition
{
    [[nodiscard]] auto RunNativeTlsServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "native";
        if (!TlsContext)
        {
            const auto Failure = co_await Detail::RetireTransportInput(std::move(Input.Inbound),
                Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            Detail::SetTransportFailure(Result, Failure);
            co_return Result;
        }
        auto Accepted = co_await Prism::Native::Accept(
            Prism::Native::AcceptRequest{std::move(Input.Inbound), *TlsContext});
        if (!Accepted)
        {
            Detail::SetTransportFailure(Result, Accepted.error());
            co_return Result;
        }
        Result.Metadata.Sni = std::move(Accepted->ServerName);
        Result.Metadata.Alpn = std::move(Accepted->Alpn);
        Result.Metadata.TlsVersion = std::move(Accepted->TlsVersion);
        Result.Metadata.EchAccepted = Accepted->EchAccepted;
        Result.Metadata.NativeTlsEstablished = true;
        Result.Transport = std::move(Accepted->Transport);
        co_return Result;
    }

    [[nodiscard]] auto MakeNativeTlsServerAccept(std::shared_ptr<Net::ssl::context> TlsContext)
        -> CarrierAcceptFn
    {
        return [TlsContext = std::move(TlsContext)](
                   Core::CarrierAcceptInput Input) -> Net::awaitable<Core::TransportAcceptResult>
        { return RunNativeTlsServerAccept(TlsContext, std::move(Input)); };
    }
} // namespace Prism::Composition::Recognition
