/**
 * @file QuicInput.cpp
 * @brief QUIC provider 准备输入验证实现。
 */

#include <Prism/Account/Material.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>

#include <string>
#include <utility>

namespace Prism::Protocols
{
    [[nodiscard]] auto IsUsableQuicExecutor(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        try
        {
            if (!Prism::Executor::ExecutorReaper::CanDispatch(Executor))
                return false;
            if (!Prism::Executor::IoContextOwner::Find(Executor))
                return true;
            return !Prism::Executor::IoContextOwner::Storage(Executor)->IsSealed();
        }
        catch (...)
        {
            return false;
        }
    }

    [[nodiscard]] auto SelectUsableQuicSlot(const Prism::Contract::SharedQuicExecutorPool& Pool,
        const std::size_t Start) noexcept
        -> std::optional<QuicExecutorPlacement>
    {
        if (!Pool || Pool->empty())
            return std::nullopt;
        const auto Begin = Start % Pool->size();
        for (std::size_t Step = 0; Step < Pool->size(); ++Step)
        {
            const auto Offset = (Begin + Step) % Pool->size();
            const auto& Slot = (*Pool)[Offset];
            if (!Slot.WorkerId || !IsUsableQuicExecutor(Slot.Executor))
                continue;
            return QuicExecutorPlacement{Offset, Slot.WorkerId, Slot.Executor};
        }
        return std::nullopt;
    }

    [[nodiscard]] auto PlaceQuicExecutor(const Prism::Contract::SharedQuicExecutorPool& Pool,
        const Prism::SessionId Session, boost::asio::any_io_executor Fallback)
        -> std::optional<QuicExecutorPlacement>
    {
        if (!Pool || Pool->empty())
        {
            if (!IsUsableQuicExecutor(Fallback))
                return std::nullopt;
            return QuicExecutorPlacement{0, {}, std::move(Fallback)};
        }

        const auto Start =
            static_cast<std::size_t>(Session.Value() % static_cast<std::uint64_t>(Pool->size()));
        return SelectUsableQuicSlot(Pool, Start);
    }

    [[nodiscard]] auto ValidateQuic(const QuicInput& Input,
        const Prism::Contract::QuicBindingServices& Services)
        -> std::expected<void, Prism::Contract::ProviderFailure>
    {
        using E = Prism::Contract::ProviderError;
        auto Fail = [&Input](const E Code, std::string Path)
        { return std::unexpected(Prism::Contract::ProviderFailure{Code, Input.Instance, std::move(Path)}); };
        if (!Services.Listener.Tls)
            return Fail(E::MissingTls, "Quic.Tls");
        if (!Services.Listener.Executor || !Services.Listener.Socket ||
            Services.Listener.Socket->get_executor() != Services.Listener.Executor)
        {
            return Fail(E::InvalidConfiguration, "Quic.Listener");
        }
        if (!IsUsableQuicExecutor(Services.Listener.Executor))
        {
            return Fail(E::DispatchUnavailable, "Quic.Executor");
        }
        if (!Services.Streams || !Services.Relay)
            return Fail(E::MissingEgress, "Quic.Streams");
        if (!Services.Associations)
            return Fail(E::MissingEgress, "Quic.Associations");
        if (Input.Instance.empty())
            return Fail(E::InvalidConfiguration, "Id");
        if (Input.Config.Alpn.empty())
            return Fail(E::InvalidConfiguration, "Quic.Alpn");
        if (Input.Config.MaxStreams == 0)
            return Fail(E::InvalidConfiguration, "Quic.MaxStreams");
        if (Input.Config.MaxDatagrams == 0)
            return Fail(E::InvalidConfiguration, "Quic.MaxDatagrams");
        if (Input.Config.HandshakeTimeoutMs == 0)
            return Fail(E::InvalidConfiguration, "Quic.HandshakeTimeoutMs");
        if (Input.Config.IdleTimeoutMs == 0)
            return Fail(E::InvalidConfiguration, "Quic.IdleTimeoutMs");
        return {};
    }

    [[nodiscard]] auto ValidateQuicAuthentication(const QuicInput& Input,
        const Prism::Contract::AuthServices& Authentication)
        -> std::expected<CredentialPin, Prism::Contract::ProviderFailure>
    {
        using E = Prism::Contract::ProviderError;
        auto Fail = [&Input](const E Code, std::string Path)
        { return std::unexpected(Prism::Contract::ProviderFailure{Code, Input.Instance, std::move(Path)}); };
        if (!Authentication.Matches(Input.Generation))
            return Fail(E::GenerationMismatch, "Generation");
        if (!Authentication.Credentials || !Authentication.Authenticator)
            return Fail(E::MissingAuthentication, "Authentication");
        CredentialPin Credential;
        bool Invalid = false;
        const auto Enumerated =
            Authentication.Credentials.ForEachCredential(Prism::Account::CredentialKind::Token,
                [&Credential, &Invalid](const auto& Binding, const auto& Material)
                {
                    auto Pinned = CredentialPin::Pin(Binding, Material);
                    if (!Pinned || Credential)
                        Invalid = true;
                    else
                        Credential = std::move(*Pinned);
                });
        if (!Enumerated || Invalid || !Credential)
            return Fail(E::InvalidCredential, "Quic.CredentialSecretRef");
        return Credential;
    }
} // namespace Prism::Protocols
