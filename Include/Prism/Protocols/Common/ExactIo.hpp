/**
 * @file ExactIo.hpp
 * @brief 协议握手使用的精确传输读写组合。
 * @details 读写累计字节并报告底层结果。
 */
#pragma once

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <system_error>

namespace Prism::Protocol::Common
{
    namespace Net = boost::asio;

    /**
     * @brief 将协议错误转换为失败分类。
     * @param Value 待转换的协议错误。
     * @return 对应分类的失败结果。
     */
    [[nodiscard]] inline auto FailureFromProtocolError(const Prism::Error Value) noexcept
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::ToCode(Prism::make_error_code(Value))};
    }

    /**
     * @brief 从 I/O 结果提取失败信息。
     * @param Result 待提取的 I/O 结果。
     * @return 原有失败信息，包括原生错误类别和值。
     */
    [[nodiscard]] inline auto FailureFromIo(const Prism::IoResult& Result) noexcept
        -> Prism::Fault::Failure
    {
        return Result.Failure;
    }

    /**
     * @brief 读取并填满调用方缓冲。
     * @param Transport 借用的共享句柄，须保持有效且不变至协程结束。
     * @param[out] Buffer 接收数据的缓冲，须保持有效至协程结束；失败时可能部分写入。
     * @return 等待读取结束后交付累计字节和结果；有效计数下保留底层失败。
     * @note 传输为空返回 IoError；底层成功但没有进展时返回 WouldBlock。
     * @note 底层报告超量字节时返回 IoError，并保留原生错误。
     */
    [[nodiscard]] auto ReadExactIo(const Prism::SharedIoCarrier& Transport, std::span<std::uint8_t> Buffer)
        -> Net::awaitable<Prism::IoResult>;

    /**
     * @brief 向传输写入完整缓冲。
     * @param Transport 借用的共享句柄，须保持有效且不变至协程结束。
     * @param Buffer 待写入的数据，须保持有效且不变至协程结束。
     * @return 等待写入结束后交付累计字节和结果；有效计数下保留底层失败。
     * @note 传输为空返回 IoError；底层成功但没有进展时返回 WouldBlock。
     * @note 底层报告超量字节时返回 IoError，并保留原生错误。
     */
    [[nodiscard]] auto WriteAllIo(const Prism::SharedIoCarrier& Transport,
        std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<Prism::IoResult>;
} // namespace Prism::Protocol::Common
