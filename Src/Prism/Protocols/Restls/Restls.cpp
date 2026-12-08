/**
 * @file Restls.cpp
 * @brief Restls 公开工厂与服务端会话实现。
 */
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Protocols/Restls.hpp>
#include <Prism/Protocols/Restls/Detail/ServerSession.hpp>

#include <chrono>
#include <memory>
#include <utility>

namespace Prism::Restls::Detail
{
    SrvSession::State::State(Net::any_io_executor Executor) : Signal(std::move(Executor))
    {
        Signal.expires_at(std::chrono::steady_clock::time_point::max());
    }

    SrvSession::SrvSession(ServerOptions Options) : Options_(std::move(Options))
    {
    }
} // namespace Prism::Restls::Detail

namespace Prism::Restls
{
    auto Failure::Succeeded() const noexcept
        -> bool
    {
        return Code == Prism::Error::None && !Native;
    }

    auto Failure::Failed() const noexcept
        -> bool
    {
        return !Succeeded();
    }

    auto ToFaultFailure(const Failure& Value) noexcept
        -> Prism::Fault::Failure
    {
        const auto ErrorCode = Prism::make_error_code(Value.Code);
        return {Prism::Fault::ToCode(ErrorCode), Value.Native};
    }

    auto ProtocolFailure(const Prism::Error Code) noexcept
        -> Failure
    {
        return {Code, {}};
    }

    auto PreserveFirstFailure(Failure Primary, Failure Cleanup) noexcept
        -> Failure
    {
        if (Primary.Failed())
        {
            return Primary;
        }
        return Cleanup;
    }

    ServerSession::ServerSession(ServerOptions Options)
        : Owner_(std::make_unique<Detail::SrvSession>(std::move(Options)))
    {
    }

    ServerSession::~ServerSession() noexcept = default;

    auto ServerSession::Run(SharedIoTransport Inbound, const ServerConfig& Config)
        -> Net::awaitable<Result<SharedConn>>
    {
        auto Outcome = co_await Owner_->Run(std::move(Inbound), Config);
        if (!Outcome)
        {
            co_return std::unexpected(Outcome.error());
        }
        co_return SharedConn(std::move(*Outcome));
    }
} // namespace Prism::Restls
