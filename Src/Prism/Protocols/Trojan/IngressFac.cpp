/** @file IngressFac.cpp @brief Trojan ingress 发布与目标转换实现。 */
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Mux/RootOpts.hpp>
#include <Prism/Protocols/Trojan/Datagram/DgramSess.hpp>
#include <Prism/Protocols/Trojan/Dgram.hpp>
#include <Prism/Contract/Ingress/MuxRootReq.hpp>

#include "Detail/Target.hpp"

#include <exception>
#include <utility>

namespace Prism::Trojan
{

    IngressFac::IngressFac(std::shared_ptr<const Binding> Owner, IngressRoute Route)
        : Binding_(std::move(Owner)), Route_(std::move(Route))
    {
    }

    IngressFac::~IngressFac() = default;

    auto IngressFac::Name() const
        -> std::string_view
    {
        return "trojan";
    }

    auto IngressFac::Close() noexcept
        -> void
    {
        Binding_->Close();
    }

    auto IngressFac::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Binding_->Drain();
    }

    auto IngressFac::IsRetired() const noexcept
        -> bool
    {
        return Binding_->IsRetired();
    }

    auto IngressFac::GenerationUseState() const noexcept
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>
    {
        return Binding_->GenerationUseState();
    }

    auto IngressFac::Accept(Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        auto Inbound = std::move(Input.Inbound);
        auto Metadata = std::move(Input.Metadata);
        auto Bytes = std::move(Input.Bytes);
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Inbound);
        if (!Prepared)
            co_return std::unexpected(Prepared.error());
        auto Admission = std::move(*Prepared);
        if (!Inbound || !Bytes)
        {
            co_return co_await Admission.Reject(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Started = Binding_->Begin(Inbound);
        if (!Started)
        {
            co_return co_await Admission.Reject(Started.error());
        }
        auto Attempt = std::move(*Started);
        auto Material = Binding_->Material();
        if (!Material)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(
                Admission, Attempt, Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        auto Accepted = co_await AcceptConnection(Inbound, Material->Configuration);
        if (!Accepted)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt, Accepted.error());
        }
        auto Connection = Accepted->Connection;
        if (const auto Tracked = Track(Admission, Attempt, Connection); !Tracked)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt, Tracked.error());
        }
        auto Plane = std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>{
            std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument})};
        try
        {
            Plane = BuildPlane(PlaneBuildRequest{std::move(*Accepted), std::move(Metadata), Route_,
                                                 Material->Datagrams, Attempt.Owner(),
                                                 Material->GenerationUseState});
        }
        catch (...)
        {
            Plane = std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        if (!Plane)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt, Plane.error());
        }
        co_return co_await Prism::Protocols::AdmitProviderPlane(Admission, Attempt, std::move(*Plane));
    }

    auto IngressFac::AcceptConnection(const Prism::SharedIoCarrier& Inbound,
                                          const ServerConfig& Configuration)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
    {
        try
        {
            co_return co_await Trojan::Accept(Inbound, Configuration);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
    }

    auto IngressFac::Track(Prism::Contract::InboundAdm& Admission, Binding::AcceptAttempt& Attempt,
                               const Prism::SharedIoCarrier& Connection)
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Owned = Attempt.Owner()->Track(Connection);
        if (!Owned)
        {
            (void)Admission.Track(Connection);
            return std::unexpected(Owned.error());
        }
        return Admission.Track(Connection);
    }

    auto Binding::WithIngress(IngressRoute Route) const
        -> std::shared_ptr<IngressFac>
    {
        if (!Material())
            return {};
        if (Route.Mux && !Lifetime_->AddMux(Route.Mux))
            return {};
        return std::shared_ptr<IngressFac>(new IngressFac(shared_from_this(), std::move(Route)));
    }

    auto IngressFac::BuildPlane(PlaneBuildRequest Input) const
        -> std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>
    {
        auto Accepted = std::move(Input.Accepted);
        auto Request = std::move(Accepted.Request);
        auto Connection = std::move(Accepted.Connection);
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Protocol = Prism::Contract::ProtocolType::Trojan;
        if (Request.Cmd != Command::Mux)
        {
            auto Target = Detail::ToNetworkTarget(Request.Target);
            if (!Target)
            {
                return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadAddress));
            }
            Plane.Target = std::move(*Target);
        }
        Plane.AccountId = Connection->AccountId();
        Plane.Identity = std::string(Connection->Identity());
        Plane.AccountLease = Connection->TakeAuthLease();
        Plane.ProtocolAuthenticated = true;

        const bool UseMux = Input.Route.Mux && Request.Cmd == Command::Connect &&
            Request.Target.Type == AddressType::Domain &&
            Prism::Mux::IsDestination(Request.Target.Host, Request.Target.Port);
        if (Request.Cmd == Command::Mux || UseMux)
        {
            Plane.Root = Prism::Contract::MuxRootDataPlane{Connection, {}};
            if (Input.Route.Mux)
            {
                auto RootRequest = Prism::Contract::MuxRootReq::Prepare(
                    std::move(Input.RootOwner), std::move(Input.UseState), std::move(Plane));
                if (!RootRequest)
                {
                    return std::unexpected(RootRequest.error());
                }
                auto Created = Input.Route.Mux->Create(std::move(*RootRequest));
                if (!Created)
                {
                    return std::unexpected(Created.error());
                }
                return std::move(Created->Plane);
            }
        }
        else if (Request.Cmd == Command::UdpAssociate)
        {
            auto Carrier = std::make_shared<Dgram<>>(Connection);
            auto Session =
                DgramSess::Create(Carrier,
                                        DgramSess::Options{Input.Datagrams,
                                                                 {.Request = std::move(Input.Metadata),
                                                                  .Identity = Plane.Identity,
                                                                  .DisplayIdentity = Plane.DisplayIdentity,
                                                                  .Protocol = Plane.Protocol,
                                                                  .AccountId = Plane.AccountId}});
            if (!Session)
            {
                return std::unexpected(Session.error());
            }
            Plane.Root = Prism::Contract::DatagramDataPlane{Carrier, std::move(*Session)};
        }
        else
        {
            Plane.Root = Prism::Contract::StreamDataPlane{Connection};
        }
        return Plane;
    }

} // namespace Prism::Trojan
