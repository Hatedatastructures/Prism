/**
 * @file WsFactory.cpp
 * @brief Layering 基准 WebSocket 客户端与服务端工厂绑定实现。
 */
#include "WsFactory.hpp"

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Transport/WebSocket.hpp>

#include <utility>

#include "../../../Protocols/Transport/WebSocket/Codec/FactHelp.hpp"

namespace Prism::Tests::Integration::Layering
{
    namespace WebSocket = Prism::Ws;

    auto WsFactory::ClientConnect(Prism::SharedIoTransport Upstream) const
        -> Net::awaitable<TransportResult>
    {
        auto Connected = co_await WebSocket::Connect(
            Prism::Tests::WsFactorySupport::MakeConnectOptionsForTest(std::move(Upstream),
                WebSocket::ClientOptions{"example.com"}));
        if (!Connected)
        {
            co_return std::unexpected(Connected.error());
        }
        if (!Connected->Connection)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        co_return Prism::SharedIoTransport(std::move(Connected->Connection));
    }

    auto WsFactory::ServerAccept(Prism::SharedIoTransport Upstream) const
        -> Net::awaitable<TransportResult>
    {
        auto Accepted = co_await WebSocket::Accept(Prism::Tests::WsFactorySupport::MakeAcceptOptionsForTest(
            std::move(Upstream), WebSocket::ServerOptions{}));
        if (!Accepted)
        {
            co_return std::unexpected(Accepted.error());
        }
        if (!Accepted->Connection)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        co_return Prism::SharedIoTransport(std::move(Accepted->Connection));
    }
} // namespace Prism::Tests::Integration::Layering
