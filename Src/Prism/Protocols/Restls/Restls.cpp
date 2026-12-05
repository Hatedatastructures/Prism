/**
 * @file Restls.cpp
 * @brief Restls 公开工厂与服务端会话实现。
 */
#include <Prism/Protocols/Restls/Restls.hpp>

#include <Prism/Protocols/Restls/Detail/Codec.hpp>
#include <Prism/Protocols/Restls/Detail/Conn.hpp>
#include <Prism/Protocols/Restls/Detail/Retirement.hpp>
#include <Prism/Protocols/Restls/Detail/SrvSession.hpp>

#include <chrono>
#include <memory>
#include <utility>

namespace Prism::Restls::Detail
{
    Retirement::Retirement(SharedIoCarrier Transport)
        : Transport_(std::move(Transport)),
          Storage_(Prism::Executor::IoCtxOwner::Storage(Transport_->Executor())),
          Reclaimer_(Prism::Executor::ExecReaper::Create(Transport_->Executor()))
    {
        for (auto* Layer = Transport_.get(); Layer; Layer = Layer->NextLayer())
        {
            Activities_.push_back(Layer->Activity());
        }
    }

    SrvSession::State::State(Net::any_io_executor Executor) : Signal(std::move(Executor))
    {
        Signal.expires_at(std::chrono::steady_clock::time_point::max());
    }

    SrvSession::SrvSession(ServerOptions Options) : Options_(std::move(Options))
    {
    }
}

namespace Prism::Restls
{
    ServerSession::ServerSession(ServerOptions Options)
        : Owner_(std::make_unique<Detail::SrvSession>(std::move(Options)))
    {
    }

    ServerSession::~ServerSession() noexcept = default;

    auto ServerSession::Run(SharedIoCarrier Inbound, const ServerConfig& Config)
        -> Net::awaitable<Result<SharedConn>>
    {
        auto Outcome = co_await Owner_->Run(std::move(Inbound), Config);
        if (!Outcome)
        {
            co_return std::unexpected(Outcome.error());
        }
        co_return SharedConn(std::move(*Outcome));
    }

    auto Connect(SharedIoCarrier Upstream, const ClientConfig& Config,
                 const std::span<const std::uint8_t> ServerRandom)
        -> Net::awaitable<Result<SharedConn>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(ProtocolFailure(Error::NotOpen));
        }
        auto Connection = std::make_shared<Detail::Conn<>>(std::move(Upstream), Config.password);
        const auto Handshake = co_await Connection->WriteHandshake(ServerRandom);
        if (!Handshake)
        {
            const auto Retired = co_await Detail::Retirement::RetireAndDrain(std::move(Connection));
            auto CleanupFailure = Failure{};
            if (!Retired)
            {
                CleanupFailure = Detail::WireFailure(Retired.error());
            }
            co_return std::unexpected(PreserveFirstFailure(Handshake.error(), CleanupFailure));
        }
        co_return SharedConn(std::move(Connection));
    }

    auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config,
                const std::span<const std::uint8_t> ServerRandom)
        -> Net::awaitable<Result<SharedConn>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(ProtocolFailure(Error::NotOpen));
        }
        auto Connection = std::make_shared<Detail::Conn<>>(std::move(Upstream), Config.password);
        const auto Handshake = co_await Connection->ReadHandshake(ServerRandom);
        if (!Handshake)
        {
            const auto Retired = co_await Detail::Retirement::RetireAndDrain(std::move(Connection));
            auto CleanupFailure = Failure{};
            if (!Retired)
            {
                CleanupFailure = Detail::WireFailure(Retired.error());
            }
            co_return std::unexpected(PreserveFirstFailure(Handshake.error(), CleanupFailure));
        }
        co_return SharedConn(std::move(Connection));
    }
}
