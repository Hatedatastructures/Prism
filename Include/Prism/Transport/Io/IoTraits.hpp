/** @file IoTraits.hpp @brief 载体共享句柄及调用接口约束。 */
#pragma once

#include <Prism/Transport/IoCarrier.hpp>

#include <concepts>
#include <cstddef>
#include <memory>
#include <span>

namespace Prism
{
    /** @brief 共享持有的载体句柄。 */
    using SharedIoCarrier = std::shared_ptr<IoCarrier>;
    /**
     * @brief 约束具有异步读写、写半关闭和控制操作的载体。
     * @tparam T 待检查的载体类型。
     */
    template <class T>
    concept IoCarrierLike =
        requires(T& Value, std::span<std::byte> Read, std::span<const std::byte> Write) {
            { Value.ReadSome(Read) } -> std::same_as<Net::awaitable<IoResult>>;
            { Value.WriteSome(Write) } -> std::same_as<Net::awaitable<IoResult>>;
            { Value.Close() } -> std::same_as<IoCarrier::ControlResult>;
            { Value.Cancel() } -> std::same_as<IoCarrier::ControlResult>;
            { Value.WriteShutdown() } -> std::same_as<Net::awaitable<IoCarrier::ControlResult>>;
        };
    static_assert(IoCarrierLike<IoCarrier>);
} // namespace Prism
