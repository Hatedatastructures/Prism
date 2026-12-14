/** @file CandidateFactory.cpp @brief protocol candidate 与 provider ingress 投影实现。 */

#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Application/Composition/Recognition/Detail/CandidatePrepare.hpp>
#include <Prism/Application/Composition/Recognition/TunnelCandidate.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

namespace Prism::Composition::Recognition
{
    namespace detail
    {
        [[nodiscard]] auto InspectAnyTlsHash(const Core::ProbeSnapshot& Snapshot,
            const std::array<std::uint8_t, 32>& ExpectedHash) noexcept
            -> Core::MatchState
        {
            const auto Data = detail::SnapshotBytes(Snapshot);
            if (Data.size() < ExpectedHash.size())
            {
                return Core::MatchState::NeedMore;
            }
            const std::string_view Got(reinterpret_cast<const char*>(Data.data()), ExpectedHash.size());
            const std::string_view Expected(reinterpret_cast<const char*>(ExpectedHash.data()),
                ExpectedHash.size());
            if (!Prism::ConstantTimeEqual(Got, Expected))
            {
                return Core::MatchState::Rejected;
            }
            return Core::MatchState::Authenticated;
        }

        [[nodiscard]] auto PrepareAnyTlsHash(const Core::PrepareContext& Context,
            const std::array<std::uint8_t, 32>& ExpectedHash) noexcept
            -> Core::PrepareResult
        {
            const auto State = InspectAnyTlsHash(Context.Snapshot, ExpectedHash);
            if (State == Core::MatchState::NeedMore)
            {
                return detail::NeedMore(Context.Candidate);
            }
            if (State == Core::MatchState::Authenticated)
            {
                return detail::Accepted(Context.Candidate);
            }
            return detail::NoMatch(Context.Candidate);
        }
    } // namespace detail

    namespace ConfiguredDetail
    {

        auto MuxForBinding(const std::string_view BindingId,
            const std::vector<Prism::Composition::Provider::BoundMux>& Muxes)
            -> std::optional<Prism::Composition::Provider::BoundMux>
        {
            if (BindingId.empty())
            {
                return std::nullopt;
            }
            for (const auto& Mux : Muxes)
            {
                if (Mux.Id == BindingId)
                {
                    return Mux;
                }
            }
            return std::nullopt;
        }

    } // namespace ConfiguredDetail

    auto CandidateFactory::PrepareBoundSs(const std::shared_ptr<Prism::Shadowsocks2022::Binding>& Binding,
        Core::PrepareContext Context)
        -> Core::PrepareResult
    {
        const auto Bytes = detail::SnapshotBytes(Context.Snapshot);
        const auto Status = Binding->Inspect(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Bytes.data()), Bytes.size()));
        if (Status == Prism::Error::None)
            return detail::Accepted(Context.Candidate);
        if (Status == Prism::Error::NeedMore)
            return detail::NeedMore(Context.Candidate);
        return detail::NoMatch(Context.Candidate);
    }

    auto CandidateFactory::PrepareHttp(Core::PrepareContext Context)
        -> Net::awaitable<Core::PrepareResult>
    {
        const auto State = detail::InspectHttp(Context.Snapshot);
        if (State == Core::MatchState::NeedMore)
        {
            co_return detail::NeedMore(Context.Candidate);
        }
        if (State == Core::MatchState::Structural || State == Core::MatchState::Authenticated)
        {
            co_return detail::Accepted(Context.Candidate);
        }
        co_return detail::NoMatch(Context.Candidate);
    }

    auto CandidateFactory::MakeHttp(CandidateOptions Options, std::shared_ptr<Prism::Http11::Binding> Factory)
        -> CandidateBinding
    {
        auto Spec = detail::BaseSpec(std::move(Options), "http", Prism::Contract::ProtocolType::Http);
        Spec.Kind = Core::CandidateKind::Cleartext;
        Spec.MinimumBytes = 1;
        Spec.FirstBytes = {'C', 'G', 'P', 'H', 'O', 'T', 'D'};
        Spec.RequiresAuthentication = true;
        Spec.Inspect = detail::InspectHttp;
        Spec.Prepare = PrepareHttp;
        Spec.InspectSatisfiesPrepare = true;
        Spec.UseAvailableWindow = true;
        return CandidateBinding{std::move(Spec), std::move(Factory)};
    }

    auto CandidateFactory::MakeSocks5(CandidateOptions Options,
        std::shared_ptr<Prism::Socks5::Binding> Binding)
        -> CandidateBinding
    {
        auto Spec = detail::BaseSpec(std::move(Options), "socks5", Prism::Contract::ProtocolType::Socks5);
        Spec.Kind = Core::CandidateKind::Cleartext;
        Spec.MinimumBytes = 2;
        Spec.FirstBytes = {Prism::Socks5::Version};
        Spec.Inspect = detail::InspectSocks5;
        Spec.UseAvailableWindow = true;
        return {std::move(Spec), std::move(Binding)};
    }

    auto CandidateFactory::MakeSs2022(CandidateOptions Options,
        std::shared_ptr<Prism::Shadowsocks2022::Binding> Binding)
        -> CandidateBinding
    {
        auto Spec =
            detail::BaseSpec(std::move(Options), "ss2022", Prism::Contract::ProtocolType::Shadowsocks);
        Spec.Kind = Core::CandidateKind::Opaque;
        Spec.RequiresAuthentication = true;
        Spec.Fallback = true;
        Spec.MinimumBytes = 43;
        Spec.UseAvailableWindow = true;
        Spec.Inspect = [](const Core::ProbeSnapshot& Snapshot)
        { return detail::InspectOpaqueLength(Snapshot, 43); };
        Spec.SyncPrepare = [Binding](const Core::PrepareContext& Context) -> Core::PrepareResult
        { return PrepareBoundSs(Binding, Context); };
        Spec.Prepare = [Binding](Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
        { co_return PrepareBoundSs(Binding, std::move(Context)); };
        return {std::move(Spec), std::move(Binding)};
    }

    auto CandidateFactory::MakeAnytls(CandidateOptions Options, Prism::Anytls::IngressOptions Config)
        -> CandidateBinding
    {
        const auto ExpectedHash = Prism::Anytls::PasswordHash(Config.Configuration.Password);
        auto Spec = detail::BaseSpec(std::move(Options), "anytls", Prism::Contract::ProtocolType::AnyTls);
        Spec.Kind = Core::CandidateKind::Opaque;
        Spec.RequiresAuthentication = true;
        Spec.Fallback = true;
        Spec.MinimumBytes = Prism::Anytls::AuthFrameHdrlen;
        Spec.InspectSatisfiesPrepare = true;
        Spec.Inspect = [ExpectedHash](const Core::ProbeSnapshot& Snapshot)
        { return detail::InspectAnyTlsHash(Snapshot, ExpectedHash); };
        Spec.SyncPrepare = [ExpectedHash](const Core::PrepareContext& Context) -> Core::PrepareResult
        { return detail::PrepareAnyTlsHash(Context, ExpectedHash); };
        Spec.Prepare = [SyncPrepare = Spec.SyncPrepare](
                           Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
        { co_return SyncPrepare(Context); };
        auto Handler = std::make_shared<Prism::Anytls::Ingress>(std::move(Config));
        return CandidateBinding{std::move(Spec), std::move(Handler)};
    }

    auto CandidateFactory::ProjectVless(CandidateOptions Options,
        const std::shared_ptr<const Prism::Vless::Binding>& Owner,
        const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
        -> std::optional<CandidateBinding>
    {
        if (!Owner)
            return std::nullopt;
        const auto Material = Owner->Material();
        if (!Material)
            return std::nullopt;
        Prism::Vless::IngressRoute Route;
        Route.EnableUdp = Options.UdpEnabled;
        if (Mux)
            Route.Mux = Mux->Owner;
        auto Handler = Owner->WithIngress(std::move(Route));
        if (!Handler)
            return std::nullopt;
        const auto Uuid = Material->Configuration.uuid;
        const auto AuthenticatorOwner = Material->Configuration.AuthenticatorOwner;
        const auto UdpEnabled = Material->Configuration.EnableUdp && Options.UdpEnabled;
        auto Spec = detail::BaseSpec(std::move(Options), "vless", Prism::Contract::ProtocolType::Vless);
        Spec.Kind = Core::CandidateKind::Cleartext;
        Spec.RequiresAuthentication = true;
        Spec.MinimumBytes = 19;
        Spec.FirstBytes = {Prism::Vless::ProtocolVersion};
        Spec.Inspect = detail::InspectVless;
        Spec.NextBoundary = detail::VlessNextBoundary;
        Spec.UseAvailableWindow = true;
        Spec.SyncPrepare = [Uuid, AuthenticatorOwner, UdpEnabled](
                               const Core::PrepareContext& Context) -> Core::PrepareResult
        {
            return detail::PrepareVless(detail::VlessPrepareRequest{Context.Candidate, Uuid,
                AuthenticatorOwner, Context.Snapshot, UdpEnabled});
        };
        Spec.Prepare = [Uuid, AuthenticatorOwner, UdpEnabled](
                           Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
        {
            co_return detail::PrepareVless(detail::VlessPrepareRequest{Context.Candidate, Uuid,
                AuthenticatorOwner, Context.Snapshot, UdpEnabled});
        };
        return CandidateBinding{std::move(Spec), std::move(Handler)};
    }

    auto CandidateFactory::ProjectTrojan(CandidateOptions Options,
        const std::shared_ptr<const Prism::Trojan::Binding>& Owner,
        const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
        -> std::optional<CandidateBinding>
    {
        if (!Owner)
            return std::nullopt;
        const auto Material = Owner->Material();
        if (!Material)
            return std::nullopt;
        Prism::Trojan::IngressRoute Route;
        if (Mux)
            Route.Mux = Mux->Owner;
        auto Handler = Owner->WithIngress(std::move(Route));
        if (!Handler)
            return std::nullopt;
        const auto EnableTcp = Material->Configuration.EnableTcp;
        const auto EnableUdp = Material->Configuration.EnableUdp && Options.UdpEnabled;
        const auto AuthenticatorOwner = Material->Configuration.AuthenticatorOwner;
        auto Spec = detail::BaseSpec(std::move(Options), "trojan", Prism::Contract::ProtocolType::Trojan);
        Spec.Kind = Core::CandidateKind::Opaque;
        Spec.RequiresAuthentication = true;
        Spec.Fallback = true;
        Spec.MinimumBytes = Prism::Trojan::CredentialLen + 2;
        Spec.Inspect = detail::InspectTrojan;
        Spec.SyncPrepare = [EnableTcp, EnableUdp, AuthenticatorOwner](
                               const Core::PrepareContext& Context) -> Core::PrepareResult
        {
            return detail::PrepareTrojan(detail::TrojanPrepareRequest{Context.Candidate, {}, EnableTcp,
                EnableUdp, AuthenticatorOwner, Context.Snapshot});
        };
        Spec.Prepare = [EnableTcp, EnableUdp, AuthenticatorOwner](
                           Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
        {
            co_return detail::PrepareTrojan(detail::TrojanPrepareRequest{Context.Candidate, {}, EnableTcp,
                EnableUdp, AuthenticatorOwner, Context.Snapshot});
        };
        return CandidateBinding{std::move(Spec), std::move(Handler)};
    }

    auto CandidateFactory::ProjectVmess(CandidateOptions Options,
        const std::shared_ptr<const Prism::Vmess::Binding>& Owner,
        const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
        -> std::optional<CandidateBinding>
    {
        if (!Owner)
            return std::nullopt;
        const auto Material = Owner->Material();
        if (!Material)
            return std::nullopt;
        Prism::Vmess::IngressRoute Route;
        if (Mux)
            Route.Mux = Mux->Owner;
        auto Handler = Owner->WithIngress(std::move(Route));
        if (!Handler)
            return std::nullopt;
        const auto Uuid = Material->Configuration.uuid;
        const auto Credentials = Material->Credentials;
        const auto UdpEnabled = Material->Configuration.EnableUdp && Options.UdpEnabled;
        auto Spec = detail::BaseSpec(std::move(Options), "vmess", Prism::Contract::ProtocolType::Vmess);
        Spec.Kind = Core::CandidateKind::Opaque;
        Spec.RequiresAuthentication = true;
        Spec.Fallback = true;
        Spec.MinimumBytes = 60;
        Spec.Inspect = [](const Core::ProbeSnapshot& Snapshot)
        { return detail::InspectOpaqueLength(Snapshot, 60); };
        Spec.SyncPrepare = [Uuid, Credentials, UdpEnabled, Owner](
                               const Core::PrepareContext& Context) -> Core::PrepareResult
        {
            return detail::PrepareVmess(detail::VmessPrepareRequest{Context.Candidate, Uuid, Credentials,
                Context.Snapshot, UdpEnabled, Owner});
        };
        Spec.Prepare = [Uuid, Credentials, UdpEnabled, Owner](
                           Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
        {
            co_return detail::PrepareVmess(detail::VmessPrepareRequest{Context.Candidate, Uuid, Credentials,
                Context.Snapshot, UdpEnabled, Owner});
        };
        return CandidateBinding{std::move(Spec), std::move(Handler)};
    }

    auto CandidateFactory::MakeVless(CandidateOptions Options,
        std::shared_ptr<const Prism::Vless::Binding> Owner,
        std::optional<Prism::Composition::Provider::BoundMux> Mux)
        -> std::optional<CandidateBinding>
    {
        return ProjectVless(std::move(Options), Owner, Mux);
    }

    auto CandidateFactory::MakeTrojan(CandidateOptions Options,
        std::shared_ptr<const Prism::Trojan::Binding> Owner,
        std::optional<Prism::Composition::Provider::BoundMux> Mux)
        -> std::optional<CandidateBinding>
    {
        return ProjectTrojan(std::move(Options), Owner, Mux);
    }

    auto CandidateFactory::MakeVmess(CandidateOptions Options,
        std::shared_ptr<const Prism::Vmess::Binding> Owner,
        std::optional<Prism::Composition::Provider::BoundMux> Mux)
        -> std::optional<CandidateBinding>
    {
        return ProjectVmess(std::move(Options), Owner, Mux);
    }

    template <typename T>
    auto CandidateFactory::ProjectProvider(CandidateOptions Options, const T& Owner,
        const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
        -> std::optional<CandidateBinding>
    {
        using Binding = std::remove_const_t<typename std::decay_t<T>::element_type>;
        if (!Owner)
        {
            return std::nullopt;
        }
        std::shared_ptr<Prism::Mux::RootBind> MuxRoot;
        if (Mux)
        {
            MuxRoot = Mux->Owner;
        }
        if constexpr (std::is_same_v<Binding, Prism::Socks5::Binding>)
        {
            auto Factory = Owner->WithAdmission(
                Prism::Socks5::Binding::AdmissionPolicy{.Mux = MuxRoot, .UdpEnabled = Options.UdpEnabled});
            if (!Factory)
            {
                return std::nullopt;
            }
            return MakeSocks5(std::move(Options), std::move(Factory));
        }
        else if constexpr (std::is_same_v<Binding, Prism::Shadowsocks2022::Binding>)
        {
            auto Factory = Owner;
            if (MuxRoot)
            {
                Factory = Owner->WithMux(MuxRoot);
            }
            if (!Factory)
            {
                return std::nullopt;
            }
            return MakeSs2022(std::move(Options), std::move(Factory));
        }
        else if constexpr (std::is_same_v<Binding, Prism::Http11::Binding>)
        {
            return MakeHttp(std::move(Options), Owner);
        }
        else if constexpr (std::is_same_v<Binding, Prism::Vless::Binding>)
        {
            return ProjectVless(std::move(Options), Owner, Mux);
        }
        else if constexpr (std::is_same_v<Binding, Prism::Trojan::Binding>)
        {
            return ProjectTrojan(std::move(Options), Owner, Mux);
        }
        else if constexpr (std::is_same_v<Binding, Prism::Vmess::Binding>)
        {
            return ProjectVmess(std::move(Options), Owner, Mux);
        }
        else if constexpr (std::is_same_v<Binding, Prism::Anytls::Binding>)
        {
            auto Projection = Owner->BeginProjection();
            if (!Projection)
            {
                return std::nullopt;
            }
            return MakeAnytls(std::move(Options), Projection->Options());
        }
        else if constexpr (std::is_same_v<Binding, Prism::Trusttunnel::Binding>)
        {
            return MakeTrusttunnelCandidate(std::move(Options), Owner->NativeTls, Owner->Wire);
        }
        else
        {
            return std::nullopt;
        }
    }

    auto CandidateFactory::MakeConfiguredProvider(CandidateOptions Options,
        const ProviderCandidateInputs& Inputs)
        -> std::optional<CandidateBinding>
    {
        const auto Mux = ConfiguredDetail::MuxForBinding(Options.BindingId, Inputs.Muxes);
        const auto Project = [&Options, &Mux](const auto& Owner) -> std::optional<CandidateBinding>
        { return ProjectProvider(Options, Owner, Mux); };
        return std::visit(Project, Inputs.Owner.Owner);
    }

} // namespace Prism::Composition::Recognition
