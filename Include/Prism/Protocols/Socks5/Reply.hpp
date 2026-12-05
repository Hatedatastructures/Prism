/**
 * @file Reply.hpp
 * @brief SOCKS5 延迟 CONNECT 应答与错误映射。
 */

#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

namespace Prism::Socks5
{

    namespace Net = boost::asio;

    /**
     * @brief 将运行时拨号错误转换为 SOCKS5 CONNECT 响应码
     * @param Status 运行时拨号状态
     * @return RFC 1928 BND 响应码
     */
    [[nodiscard]] auto ToReplyCode(Prism::Fault::Code Status)
        -> ReplyCode;

    /**
     * @brief 发送延迟 CONNECT 应答并完成失败收口
     * @param Carrier 入站传输共享所有权；协程完成前保持有效
     * @param Trace 在请求接入时捕获并随回复协程固定的诊断上下文
     * @param Status 拨号首因及 Native；仅 Code 决定 wire 响应。
     * @return 等待回复与必要关闭请求；返回写入或关闭错误，成功时返回成功状态。
     * @details 拨号或写入失败时请求关闭载体。
     * @note 载体为空且拨号失败时返回拨号错误；实际退休由载体 owner 等待。
     */
    [[nodiscard]] auto SendConnectDeferredReply(Prism::SharedIoCarrier Carrier,
                                                Prism::Diagnose::LogContext Trace,
                                                Prism::Fault::Failure Status)
        -> Net::awaitable<Prism::Fault::Failure>;

} // namespace Prism::Socks5
