/**
 * @file AcceptError.hpp
 * @brief TcpListen 的 accept 错误分类与退避策略。
 */

#pragma once

#include <boost/asio/error.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>

namespace Prism::Runtime::Detail
{

    /**
     * @brief 判定 accept 错误是否属于本地资源瞬时耗尽。
     * @param Error accept 返回的原生错误。
     * @return fd 或内核缓冲短缺时返回 true；这类错误必须退避后重试。
     */
    [[nodiscard]] auto IsAcceptResourceExhaustion(const boost::system::error_code Error) noexcept
        -> bool;

    /**
     * @brief 判定 accept 错误能否在不关闭监听 socket 的前提下重试。
     * @param Error accept 返回的原生错误。
     * @return 连接中止、操作被中断或本地资源耗尽时返回 true，其他错误返回 false。
     */
    [[nodiscard]] auto IsRecoverableAcceptError(const boost::system::error_code Error) noexcept
        -> bool;

    /**
     * @brief 计算资源耗尽后的退避时长。
     * @param ConsecutiveFailures 连续失败次数。
     * @return 从 2ms 起按 2 的幂增长、封顶 1 秒的等待时长。
     */
    [[nodiscard]] auto AcceptBackoffDelay(const std::size_t ConsecutiveFailures) noexcept
        -> std::chrono::milliseconds;

} // namespace Prism::Runtime::Detail
