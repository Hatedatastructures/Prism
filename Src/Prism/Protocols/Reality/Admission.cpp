/**
 * @file Admission.cpp
 * @brief Reality 传输 准备与准入实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Protocols/Reality.hpp>
#include <Prism/Protocols/Reality/Crypto/Record.hpp>
#include <Prism/Protocols/Reality/Crypto/SessionId.hpp>
#include <Prism/Protocols/Reality/Session/Handshake.hpp>
#include <Prism/Protocols/Reality/Session/TlsStream.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Reality
{
    namespace Detail
    {
        TlsStream::TlsStream(Prism::SharedIoTransport Transport, Tls13Keys Keys,
            std::optional<Prism::Fault::Failure> PendingTerminal)
            : Prism::Transport::LayeredTransport(std::move(Transport)), Keys_(std::move(Keys)),
              PendingTerminal_(std::move(PendingTerminal))
        {
            EVP_AEAD_CTX_zero(&ReadAead_);
            EVP_AEAD_CTX_zero(&WriteAead_);
            if (Keys_.ClientApplicationKey.size() == 16U)
            {
                ReadAeadReady_ = EVP_AEAD_CTX_init(&ReadAead_, EVP_aead_aes_128_gcm(),
                                     Keys_.ClientApplicationKey.data(), Keys_.ClientApplicationKey.size(),
                                     16U, nullptr) == 1;
            }
            if (Keys_.ServerApplicationKey.size() == 16U)
            {
                WriteAeadReady_ = EVP_AEAD_CTX_init(&WriteAead_, EVP_aead_aes_128_gcm(),
                                      Keys_.ServerApplicationKey.data(), Keys_.ServerApplicationKey.size(),
                                      16U, nullptr) == 1;
            }
        }

        TlsStream::~TlsStream()
        {
            if (ReadAeadReady_)
            {
                EVP_AEAD_CTX_cleanup(&ReadAead_);
            }
            if (WriteAeadReady_)
            {
                EVP_AEAD_CTX_cleanup(&WriteAead_);
            }
        }
        [[nodiscard]] auto ServerSessionReplayFilter() noexcept
            -> Prism::Crypto::ReplayFilter&
        {
            static Prism::Crypto::ReplayFilter Filter;
            return Filter;
        }
    } // namespace Detail

    auto VerifyPrepared(const PreparedRequest& Request)
        -> std::expected<VerifiedClient, Prism::Fault::Failure>
    {
        const auto Authenticated = Detail::AuthenticateClient(Request);
        if (!Authenticated)
        {
            return std::unexpected(Authenticated.error());
        }
        static_assert(KeyLen == 32U && SessionIdAuthLen == 32U);
        return VerifiedClient{Authenticated->AuthKey, Authenticated->SessionId};
    }

    auto AcceptPrepared(PreparedRequest Request, std::optional<VerifiedClient> Verified)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        auto PreparedAdmission = co_await Prism::Contract::InboundAdmission::Prepare(Request.Inbound);
        if (!PreparedAdmission)
        {
            co_return std::unexpected(PreparedAdmission.error());
        }
        auto Admission = std::move(*PreparedAdmission);
        auto Inbound = Request.Inbound;
        if (!Inbound)
        {
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}));
        }

        Detail::AuthenticatedClient ClientMaterial{};
        if (Verified)
        {
            ClientMaterial.AuthKey = Verified->AuthKey;
            ClientMaterial.SessionId = Verified->SessionId;
        }
        else
        {
            auto Authenticated = Detail::AuthenticateClient(Request);
            if (!Authenticated)
            {
                co_return std::unexpected(co_await Admission.Retire(Authenticated.error()));
            }
            ClientMaterial = *Authenticated;
        }
        const auto NowSeconds = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
                                    .count();
        std::int64_t ReplayWindowSeconds{240};
        if (Request.Config.MaxTimeDiffSeconds > 0U)
        {
            ReplayWindowSeconds = static_cast<std::int64_t>(Request.Config.MaxTimeDiffSeconds) * 2;
        }
        const auto ReplayToken =
            std::span<const std::uint8_t, SessionIdAuthLen>(ClientMaterial.SessionId).last<16>();
        if (!Detail::ServerSessionReplayFilter().CheckAndInsert(
                ReplayToken, NowSeconds, ReplayWindowSeconds))
        {
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::Unauth}));
        }
        auto Handshake = Detail::BuildServerHandshake(Request, ClientMaterial);
        if (!Handshake)
        {
            co_return std::unexpected(co_await Admission.Retire(Handshake.error()));
        }
        const auto WriteFailure = co_await Detail::WriteServerFlight(Inbound, *Handshake);
        if (WriteFailure.Failed())
        {
            co_return std::unexpected(co_await Admission.Retire(WriteFailure));
        }
        const auto FinishedFailure =
            co_await Detail::VerifyClientFinished(Inbound, Request.RawMessage, *Handshake);
        if (FinishedFailure.Failed())
        {
            co_return std::unexpected(co_await Admission.Retire(FinishedFailure));
        }

        std::shared_ptr<Detail::TlsStream> Stream;
        Prism::Fault::Failure ConstructionFailure;
        try
        {
            Stream = std::make_shared<Detail::TlsStream>(std::move(Inbound), std::move(Handshake->Keys),
                std::move(Handshake->PendingTerminal));
        }
        catch (...)
        {
            ConstructionFailure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
        }
        if (ConstructionFailure.Failed())
        {
            co_return std::unexpected(co_await Admission.Retire(ConstructionFailure));
        }

        const auto Tracked = Admission.Track(std::static_pointer_cast<Prism::IoTransport>(Stream));
        if (!Tracked)
        {
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = Prism::Contract::StreamDataPlane{Stream, {}};
            const auto Rejected = co_await Admission.Reject(std::move(Plane), Tracked.error());
            co_return std::unexpected(Rejected.error());
        }
        Admission.Release();
        co_return std::static_pointer_cast<Prism::IoTransport>(std::move(Stream));
    }
} // namespace Prism::Reality
