/** @file StreamWire.hpp @brief Hysteria2 原始流请求和响应的内部 wire 接口。 */
#pragma once

#include <Prism/Network/Target.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Hysteria2::StreamDetail
{
    namespace Net = boost::asio;

    /** @brief 原始请求或字段的解析状态。 */
    enum class ParseResult : std::uint8_t
    {
        /** @brief 输入不足，需等待更多字节。 */
        NeedMore,
        /** @brief 输入不满足请求格式。 */
        Invalid,
        /** @brief 当前字段或请求已完整解析。 */
        Ready,
    };

    /** @brief 解析出的转发目标及已消费输入长度。 */
    struct RawRequest final
    {
        /** @brief 请求目标。 */
        Prism::Network::Target Target;
        /** @brief 请求头及填充占用的字节数。 */
        std::size_t Consumed{0};
    };

    /**
     * @brief 解析原始流的目标和填充。
     * @param Data 待解析字节，调用期间保持有效。
     * @param[out] Output 接收解析结果；尚未完成时也可能部分更新。
     * @return 返回输入不足、格式错误或解析完成的状态。
     */
    [[nodiscard]] auto ParseRawRequest(std::span<const std::byte> Data, RawRequest& Output)
        -> ParseResult;

    /**
     * @brief 写出原始流成功响应头。
     * @param Provider 非空的流提供者句柄，须保持有效至协程结束。
     * @return 等待写入结束；全部写入返回 true，错误码、无进展或报告超量时返回 false。
     */
    [[nodiscard]] auto WriteTcpResponseHeader(const Prism::Quic::SharedStreamProvider& Provider)
        -> Net::awaitable<bool>;
} // namespace Prism::Hysteria2::StreamDetail
