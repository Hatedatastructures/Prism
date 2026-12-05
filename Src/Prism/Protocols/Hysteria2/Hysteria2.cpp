/**
 * @file Hysteria2.cpp
 * @brief Hysteria2 简化流连接工厂实现。
 */

#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <memory>
#include <tuple>
#include <utility>

namespace Prism::Hysteria2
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
        auto Connection = std::make_shared<Conn<>>(std::move(Upstream), Config.password);
        const auto ErrorCode = co_await Connection->WriteHandshake(Target);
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
            std::move(Upstream),
            Config.password,
            Config.AuthenticatorOwner);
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

} // namespace Prism::Hysteria2
