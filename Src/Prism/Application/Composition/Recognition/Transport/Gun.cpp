/** @file Gun.cpp @brief Gun/Grpc server 传输 adapter 实现。 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/Gun.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>

#include <exception>
#include <memory>
#include <new>
#include <utility>

namespace Prism::Composition::Recognition
{
    [[nodiscard]] auto RunGunServerAccept(GunServerAcceptOptions Options, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "gun";
        if (!Options.TlsContext)
        {
            const auto Failure = co_await Detail::RetireTransportInput(std::move(Input.Inbound),
                Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            Detail::SetTransportFailure(Result, Failure);
            co_return Result;
        }
        if (Options.Mode != GunServerMode::GunLite && Options.Mode != GunServerMode::Grpc)
        {
            const auto Failure = co_await Detail::RetireTransportInput(std::move(Input.Inbound),
                Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            Detail::SetTransportFailure(Result, Failure);
            co_return Result;
        }
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Input.Inbound);
        if (!Prepared)
        {
            Detail::SetTransportFailure(Result, Prepared.error());
            co_return Result;
        }
        auto Admission = std::move(*Prepared);
        std::exception_ptr Fatal;
        Prism::SharedIoTransport TransportOwner;
        bool AdmissionReleased = false;
        try
        {
            auto Tls = co_await Prism::Native::Accept(
                Prism::Native::AcceptRequest{std::move(Input.Inbound), *Options.TlsContext});
            if (!Tls)
            {
                Detail::SetTransportFailure(Result, co_await Admission.Retire(Tls.error()));
                co_return Result;
            }
            Result.Metadata.Sni = std::move(Tls->ServerName);
            Result.Metadata.Alpn = std::move(Tls->Alpn);
            Result.Metadata.TlsVersion = std::move(Tls->TlsVersion);
            Result.Metadata.EchAccepted = Tls->EchAccepted;
            Result.Metadata.NativeTlsEstablished = true;
            TransportOwner = std::static_pointer_cast<Prism::IoTransport>(std::move(Tls->Transport));
            const auto Tracked = Admission.Track(TransportOwner);
            if (!Tracked)
            {
                auto Failure = co_await Admission.Retire(Tracked.error());
                Failure = co_await Detail::RetireTransportInput(TransportOwner, Failure);
                Detail::SetTransportFailure(Result, Failure);
                co_return Result;
            }
            if (Options.Mode == GunServerMode::Grpc)
            {
                auto Connection = co_await Prism::Gun::Grpc::GrpcStream::Accept(TransportOwner,
                    Prism::Gun::Grpc::Config{Options.Config.Path, {},
                        Prism::Gun::Grpc::DefaultMaxMessageBytes});
                if (!Connection)
                {
                    Detail::SetTransportFailure(Result, co_await Admission.Retire(Connection.error()));
                    co_return Result;
                }
                Result.Transport = std::move(*Connection);
                Admission.Release();
                co_return Result;
            }

            Admission.Release();
            AdmissionReleased = true;
            auto Accepted = co_await Prism::Gun::Accept(TransportOwner, Options.Config);
            if (!Accepted)
            {
                Detail::SetTransportFailure(Result, Accepted.error());
                co_return Result;
            }
            Result.Transport = std::move(Accepted->Connection);
            co_return Result;
        }
        catch (const std::bad_alloc&)
        {
            Fatal = std::current_exception();
        }
        const auto Cause = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Fatal));
        auto Failure = Cause;
        if (AdmissionReleased)
        {
            Failure = co_await Detail::RetireTransportInput(TransportOwner, Cause);
        }
        else
        {
            Failure = co_await Admission.Retire(Cause);
        }
        Detail::SetTransportFailure(Result, Failure);
        co_return Result;
    }

    [[nodiscard]] auto MakeGunServerAccept(GunServerAcceptOptions Options)
        -> CarrierAcceptFn
    {
        return [Options = std::move(Options)](
                   Core::CarrierAcceptInput Input) -> Net::awaitable<Core::TransportAcceptResult>
        { return RunGunServerAccept(Options, std::move(Input)); };
    }
} // namespace Prism::Composition::Recognition
