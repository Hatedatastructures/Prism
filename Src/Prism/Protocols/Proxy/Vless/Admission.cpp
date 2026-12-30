/**
 * @file Admission.cpp
 * @brief VLESS ingress 与包工厂实现。
 */
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Vless/Admission.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Tunnel.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/RootSession.hpp>
#include <Prism/Protocols/Multiplex/Root/Options.hpp>

#include <exception>
#include <utility>

namespace Prism::Vless
{

    Ingress::Ingress(std::shared_ptr<const Binding> Owner, IngressRoute Route)
        : Binding_(std::move(Owner)), Route_(std::move(Route))
    {
    }

    Ingress::~Ingress() = default;

    auto Ingress::Name() const
        -> std::string_view
    {
        return "vless";
    }

    auto Ingress::Close() noexcept
        -> void
    {
        Binding_->Close();
    }

    auto Ingress::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Binding_->Drain();
    }

    auto Ingress::IsRetired() const noexcept
        -> bool
    {
        return Binding_->IsRetired();
    }

    auto Ingress::GenerationUseState() const noexcept
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>
    {
        return Binding_->GenerationUseState();
    }

    auto Ingress::Accept(Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        auto Inbound = std::move(Input.Inbound);
        auto Metadata = std::move(Input.Metadata);
        auto Bytes = std::move(Input.Bytes);
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Inbound);
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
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
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt,
                Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        auto AdmissionConfiguration = Material->Configuration;
        AdmissionConfiguration.EnableUdp = AdmissionConfiguration.EnableUdp && Route_.EnableUdp;
        auto Accepted = co_await AcceptConnection(Inbound, AdmissionConfiguration);
        if (!Accepted)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt, Accepted.error());
        }
        // Track 登记连接，Accepted 仍需把连接交给 BuildPlane。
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
                Material->Datagrams, Material->GenerationUseState, Attempt.Owner()});
        }
        catch (...)
        {
            Plane = std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        if (!Plane)
        {
            co_return co_await Prism::Protocols::RejectProviderAccept(Admission, Attempt, Plane.error());
        }
        co_return co_await Prism::Protocols::AdmitProviderPlane(Admission, Attempt, std::move(*Plane));
    }

    auto Ingress::AcceptConnection(const Prism::SharedIoTransport& Inbound, const ServerConfig& Configuration)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>
    {
        try
        {
            co_return co_await Vless::Accept(Inbound, Configuration);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto Ingress::Track(Prism::Contract::InboundAdmission& Admission, Binding::AcceptAttempt& Attempt,
        const Prism::SharedIoTransport& Connection)
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto Owned = Attempt.Owner()->Track(Connection);
        if (!Owned)
        {
            (void)Admission.Track(Connection);
            return std::unexpected(Owned.error());
        }
        return Admission.Track(Connection);
    }

    auto Binding::WithIngress(IngressRoute Route) const
        -> std::shared_ptr<Ingress>
    {
        if (!Material())
        {
            return {};
        }
        if (Route.Mux && !Lifetime_->AddMux(Route.Mux))
        {
            return {};
        }
        return std::shared_ptr<Ingress>(new Ingress(shared_from_this(), std::move(Route)));
    }

    auto MakeDatagramSession(std::shared_ptr<Conn<>> Carrier, Address Target,
        Prism::Protocols::DatagramBinding Binding)
        -> std::shared_ptr<Prism::Contract::DatagramSession>
    {
        UdpTunnelOptions Options;
        Options.Target = std::move(Target);
        Options.Services = std::move(Binding.Services);
        Options.TaskIdentity = Binding.Observation.Request.TaskIdentity;
        Options.AccountId = Binding.Observation.AccountId;
        Options.Budget = std::move(Binding.Observation.Budget);
        Options.OnFirstTarget = [Observation = Binding.Observation](const Address& AddressValue)
        {
            const auto Value = Prism::Protocol::Common::ToNetworkTarget(AddressValue);
            if (Value)
            {
                Observation.FirstTarget(*Value);
            }
        };
        Options.OnSessionEnd = [Observation = std::move(Binding.Observation)](const UdpTunnelSummary& Summary)
        { Observation.Finish({Summary.Datagrams, Summary.UpBytes, Summary.DownBytes}); };
        return std::make_shared<UdpTunnel>(std::move(Carrier), std::move(Options));
    }

    auto Ingress::BuildPlane(PlaneBuildRequest Input) const
        -> std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>
    {
        auto Accepted = std::move(Input.Accepted);
        auto Request = std::move(Accepted.Request);
        auto Connection = std::move(Accepted.Connection);
        if (!Connection)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Protocol = Prism::Contract::ProtocolType::Vless;
        if (Request.Cmd != Command::Mux)
        {
            auto Target = Prism::Protocol::Common::ToNetworkTarget(Request.Target);
            if (!Target)
            {
                return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadAddress));
            }
            Plane.Target = std::move(*Target);
        }
        Plane.AccountId = Connection->AccountId();
        Plane.Identity = std::string(Connection->Identity());
        Plane.AccountLease = Connection->TakeAuthLease();
        if (Plane.DisplayIdentity.empty() && Plane.AccountLease)
        {
            Plane.DisplayIdentity = std::string(Plane.AccountLease.DisplayIdentity());
        }
        Plane.ProtocolAuthenticated = true;
        Prism::Protocols::DatagramBinding DatagramBinding{Input.Datagrams,
            {.Request = std::move(Input.Metadata),
                .Identity = Plane.Identity,
                .DisplayIdentity = Plane.DisplayIdentity,
                .Protocol = Plane.Protocol,
                .AccountId = Plane.AccountId}};

        const bool UseMux = Input.Route.Mux && Request.Cmd == Command::Tcp &&
            Request.Target.Type == AddressType::Domain &&
            Prism::Mux::IsDestination(Request.Target.Host, Request.Target.Port);
        if (Request.Cmd == Command::Mux || UseMux)
        {
            if (Input.Route.Mux)
            {
                Plane.Root = Prism::Contract::MuxRootDataPlane{Connection, {}};
                auto RootRequest = Prism::Contract::MuxRootTicket::Prepare(std::move(Input.RootOwner),
                    Input.UseState, std::move(Plane));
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
            DatagramBinding.Observation.Budget = Prism::Account::TransferFor(Plane.AccountLease.Binding());
            auto Root = std::make_shared<Xudp::RootSession>(Connection, std::move(DatagramBinding),
                std::move(Input.UseState));
            Plane.Root = Prism::Contract::MuxRootDataPlane{Connection, std::move(Root)};
        }
        else if (Request.Cmd == Command::Udp)
        {
            DatagramBinding.Observation.Budget = Prism::Account::TransferFor(Plane.AccountLease.Binding());
            Plane.Root = Prism::Contract::DatagramDataPlane{Connection,
                MakeDatagramSession(Connection, Request.Target, std::move(DatagramBinding))};
        }
        else
        {
            Plane.Root = Prism::Contract::StreamDataPlane{Connection};
        }
        return Plane;
    }

} // namespace Prism::Vless
