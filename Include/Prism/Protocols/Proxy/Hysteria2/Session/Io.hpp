/**
 * @file Io.hpp
 * @brief Hysteria2 连接的执行器和精确读写辅助。
 * @details 连接状态和关闭仍由 Conn 负责。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace Prism::Hysteria2::Detail
{

    namespace Net = boost::asio;

    /**
     * @brief 选择构造连接时保存的执行器。
     * @param Transport 调用期间借用的底层句柄。
     * @return 底层存在时返回其执行器，否则返回空执行器。
     */
    [[nodiscard]] inline auto InitialExecutor(const Prism::SharedIoTransport& Transport)
        -> Net::any_io_executor
    {
        if (Transport)
        {
            return Transport->Executor();
        }
        return Net::any_io_executor{};
    }

    /**
     * @brief 将底层读取终态映射为协议错误。
     * @param Failure 原始传输终态；调用方仍保留 Native 信息。
     * @return Hysteria2 读取接口公开的错误分类。
     */
    [[nodiscard]] auto ReadFailureToError(const Prism::Fault::Failure& Failure) noexcept
        -> Prism::Error;

    /**
     * @brief 映射可选读取终态。
     * @param Failure 可能存在的原始传输终态。
     * @param Fallback 没有传输终态时使用的错误。
     * @return 存在终态时返回映射结果，否则返回 Fallback。
     */
    [[nodiscard]] auto ReadFailureToError(const std::optional<Prism::Fault::Failure>& Failure,
        const Prism::Error Fallback) noexcept
        -> Prism::Error;

    /**
     * @brief 精确读取一个字段，并保留同次读取附带的终态。
     * @param Transport 借用的底层传输句柄，调用方须保留至协程结束。
     * @param[out] Destination 当前字段缓冲区，须保留至协程结束；失败时可能部分写入。
     * @param[in,out] PendingTerminal 调用方持有的待读取终态，须保留至协程结束。
     * @return 等待结束后，传输为空、读取受终态阻断、无进展或长度异常时返回 true；字段完整返回 false。
     * @note 字段填满的同次读取若带终态，保存终态并返回 false。
     */
    [[nodiscard]] auto ReadExact(const Prism::SharedIoTransport& Transport,
        std::span<std::uint8_t> Destination, std::optional<Prism::Fault::Failure>& PendingTerminal)
        -> Net::awaitable<bool>;

    /**
     * @brief 向下层传输写入全部字节。
     * @param Transport 借用的底层传输句柄，调用方须保留至协程结束。
     * @param Data 待写入数据，调用方须保持有效且不变至协程结束。
     * @return 等待结束后，全部写入返回 false；传输不可用或写入失败返回 true。
     * @note 失败前可能已写入部分数据。
     */
    [[nodiscard]] auto SendBytes(const Prism::SharedIoTransport& Transport,
        std::span<const std::uint8_t> Data)
        -> Net::awaitable<bool>;

    /**
     * @brief 按已设置的类型读取地址体。
     * @param Transport 借用的底层传输句柄，调用方须保留至协程结束。
     * @param[in,out] AddressValue 提供地址类型并接收地址体，须保留至协程结束；失败时可能部分更新。
     * @param[in,out] PendingTerminal 调用方持有的待读取终态，须保留至协程结束。
     * @return 等待读取结束后交付协议错误；成功返回 Error::None。
     */
    [[nodiscard]] auto ReadAddressBody(const Prism::SharedIoTransport& Transport,
        Prism::Hysteria2::Address& AddressValue, std::optional<Prism::Fault::Failure>& PendingTerminal)
        -> Net::awaitable<Prism::Error>;

    /**
     * @brief 读取简化流请求的头部和地址。
     * @param Transport 借用的底层传输句柄，调用方须保留至协程结束。
     * @param[out] MessageValue 接收帧的对象，须保留至协程结束；失败时可能部分更新。
     * @param[in,out] PendingTerminal 调用方持有的待读取终态，须保留至协程结束。
     * @return 等待读取结束后交付协议错误；成功返回 Error::None。
     * @note 仅读取简化流请求的头部和地址，同次终态保留供后续读取。
     * @note 本函数不执行关闭、取消或半关闭。
     */
    [[nodiscard]] auto ReadFrame(const Prism::SharedIoTransport& Transport,
        Prism::Hysteria2::Message& MessageValue, std::optional<Prism::Fault::Failure>& PendingTerminal)
        -> Net::awaitable<Prism::Error>;

} // namespace Prism::Hysteria2::Detail
