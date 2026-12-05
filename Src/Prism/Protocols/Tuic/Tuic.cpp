/**
 * @file Tuic.cpp
 * @brief TUIC 流连接与数据报连接工厂实现。
 */

#include <Prism/Protocols/Tuic/Tuic.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>

#include <expected>
#include <memory>
#include <tuple>
#include <utility>

namespace Prism::Tuic
{

    auto Connect(
        SharedIoCarrier Upstream,
        const ClientConfig& Config,
        const Address& Target)
        -> Net::awaitable<std::pair<Error, SharedConn>>
    {
        if (!Upstream)
        {
            co_return std::pair{Error::NotOpen, SharedConn{}};
        }
        auto Connection = std::make_shared<Conn<>>(std::move(Upstream), Config.uuid);
        const auto TargetValue = Target;
        auto AuthStream = Config.AuthStream;
        const auto Exporter = Config.Exporter;
        const auto Password = Config.password;
        const auto AuthenticationError = co_await Connection->WriteAuthentication(
            std::move(AuthStream),
            Exporter,
            Password);
        if (AuthenticationError != Error::None)
        {
            co_return std::pair{AuthenticationError, SharedConn{}};
        }
        const auto ErrorCode = co_await Connection->WriteHandshake(TargetValue);
        SharedConn Result;
        if (ErrorCode == Error::None)
        {
            Result = SharedConn(std::move(Connection));
        }
        else
        {
            Result = SharedConn{};
        }
        co_return std::pair{ErrorCode, std::move(Result)};
    }

    auto MakeDgram(Prism::Quic::SharedDatagramProvider Provider)
        -> std::expected<SharedDgram, Prism::Fault::Failure>
    {
        if (!Provider)
        {
            return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::InvalidArgument});
        }
        auto Transport = std::make_shared<Prism::Quic::DgramLink>(std::move(Provider));
        return SharedDgram{std::make_shared<Dgram<>>(std::move(Transport))};
    }

    auto Accept(
        SharedIoCarrier Upstream,
        const ServerConfig& Config)
        -> Net::awaitable<std::tuple<Error, Message, SharedConn>>
    {
        if (!Upstream)
        {
            co_return std::tuple{Error::NotOpen, Message{}, SharedConn{}};
        }
        auto Connection = std::make_shared<Conn<>>(
            std::move(Upstream), Config.uuid, Config.AuthenticatorOwner);
        auto AuthStream = Config.AuthStream;
        ServerAuthenticationMaterial AuthenticationMaterial{
            .Exporter = Config.Exporter,
            .ExporterContext = Config.password,
            .Credential = Config.Credential};
        const auto Authentication = co_await Connection->ReadAuthentication(
            std::move(AuthStream), std::move(AuthenticationMaterial));
        const auto AuthenticationError = Authentication.EffectiveStatus();
        if (AuthenticationError != Error::None)
        {
            co_return std::tuple{AuthenticationError, Message{}, SharedConn{}};
        }
        auto [ErrorCode, Request] = co_await Connection->ReadHandshake();
        SharedConn Result;
        if (ErrorCode == Error::None)
        {
            Result = SharedConn(std::move(Connection));
        }
        else
        {
            Result = SharedConn{};
        }
        co_return std::tuple{ErrorCode, std::move(Request), std::move(Result)};
    }

} // namespace Prism::Tuic
