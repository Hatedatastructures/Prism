/** @file NativeRelay.hpp @brief 原生出站 socket 的会话数据面。 */
#pragma once

#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/IByteStream.hpp>

#include <expected>
#include <memory>

namespace Prism::Runtime
{
    struct SessionRunContext;

    [[nodiscard]] auto PrepareNativeRelay(SessionRunContext& Run)
        -> std::expected<std::unique_ptr<Prism::Transport::IByteStream>, Prism::Fault::Failure>;

    [[nodiscard]] auto RunNativeRelay(SessionRunContext& Run,
        std::unique_ptr<Prism::Transport::IByteStream> Outbound)
        -> boost::asio::awaitable<Prism::Network::Relay::Result>;
} // namespace Prism::Runtime
