/**
 * @file Traits.hpp
 * @brief 载体共享句柄及调用接口约束。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>

#include <concepts>
#include <cstddef>
#include <memory>
#include <span>

namespace Prism
{
    /** @brief 共享持有的载体句柄。 */
    using SharedIoTransport = std::shared_ptr<IoTransport>;
    /**
     * @brief 约束具有异步读写、写半关闭和控制操作的载体。
     * @tparam T 待检查的载体类型。
     */
    template <class T>
    concept IoTransportLike =
        requires(T& Value, std::span<std::byte> Read, std::span<const std::byte> Write) {
            { Value.ReadSome(Read) } -> std::same_as<Net::awaitable<IoResult>>;
            { Value.WriteSome(Write) } -> std::same_as<Net::awaitable<IoResult>>;
            { Value.Close() } -> std::same_as<IoTransport::ControlResult>;
            { Value.Cancel() } -> std::same_as<IoTransport::ControlResult>;
            { Value.WriteShutdown() } -> std::same_as<Net::awaitable<IoTransport::ControlResult>>;
        };
    static_assert(IoTransportLike<IoTransport>);
} // namespace Prism
