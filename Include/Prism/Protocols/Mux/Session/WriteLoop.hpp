/**
 * @file WriteLoop.hpp
 * @brief 多路复用会话的底层帧写入。
 */

#pragma once

#include <cstdint>
#include <span>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Mux::Detail
{

    /** @brief 一个帧写入的协议结果与原始传输终态。 */
    struct FrameWriteResult final
    {
        /** @brief 会话使用的协议错误码。 */
        ProtocolEc ErrorCode{};
        /** @brief 底层传输终态或本地构造的失败。 */
        Prism::Fault::Failure Terminal{};
    };

    /**
     * @brief 写入一个帧缓冲并保留底层终态。
     * @param Raw 按值持有的底层传输共享句柄。
     * @param Buffer 待写入帧，须保持有效且不变至协程完成。
     * @return 等待写入结束；返回协议错误与传输终态，成功时两项均成功。
     * @details 失败优先；零字节或超报为 BrokenPipe。
     */
    [[nodiscard]] auto WriteFrame(
        SharedIoCarrier Raw,
        std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<FrameWriteResult>;

} // namespace Prism::Mux::Detail
