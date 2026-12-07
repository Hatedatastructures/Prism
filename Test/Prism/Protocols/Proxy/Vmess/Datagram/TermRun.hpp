/**
 * @file TermRun.hpp
 * @brief VMess 数据报终态场景的共享测试入口。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

namespace Prism::Testing::VmessDatagram
{
    /**
     * @brief 验证完整数据报先于同次终态交付。
     * @param Terminal 完整数据报之后的底层终态。
     * @return 完整数据报、终态和资源排空检查完成后结束。
     */
    [[nodiscard]] auto RunCompleteDatagramPrecedesTerminal(Prism::Fault::Failure Terminal)
        -> boost::asio::awaitable<void>;

    /**
     * @brief 验证只收到完整头部时终态不产生数据报。
     * @param Terminal 完整头部之后的底层终态。
     * @return 头部失败、重试粘滞和资源排空检查完成后结束。
     */
    [[nodiscard]] auto RunCompleteHeaderTerminal(Prism::Fault::Failure Terminal)
        -> boost::asio::awaitable<void>;

    /**
     * @brief 验证部分负载后的终态不产生数据报且重试保持粘滞。
     * @param Terminal 部分负载之后的底层终态。
     * @return 首次失败、重试和资源排空检查完成后结束。
     */
    [[nodiscard]] auto RunPartialPayloadTerminalIsSticky(Prism::Fault::Failure Terminal)
        -> boost::asio::awaitable<void>;

    /**
     * @brief 验证首帧前 EOF 保持粘滞且不会重复读取。
     * @return 首次 EOF、重试和资源排空检查完成后结束。
     */
    [[nodiscard]] auto RunZeroByteEofBeforeFirstFrameIsSticky()
        -> boost::asio::awaitable<void>;

    /**
     * @brief 验证认证结束标记后的边界终态。
     * @param Terminal 认证结束标记之后的底层终态。
     * @return 结束标记、终态、重试和资源排空检查完成后结束。
     */
    [[nodiscard]] auto RunZeroLengthEofMarker(Prism::Fault::Failure Terminal)
        -> boost::asio::awaitable<void>;

    /**
     * @brief 验证认证长度读取的空帧和超长头部行为。
     * @param Overlength 是否注入超长认证头部。
     * @return 所选长度场景及其重试检查完成后结束。
     */
    [[nodiscard]] auto RunAuthenticatedLengthRead(bool Overlength)
        -> boost::asio::awaitable<void>;
} // namespace Prism::Testing::VmessDatagram
