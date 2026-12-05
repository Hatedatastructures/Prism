/**
 * @file SingMux.hpp
 * @brief sing-mux 会话协商、虚拟流请求与服务端响应契约。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>

#include <Prism/Foundation/Fault/Failure.hpp>
#include "SingCodec.hpp"
#include <Prism/Protocols/Mux/SingMux/Types.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Mux::Detail::SingMux
{

    namespace Net = boost::asio;

    /** @brief 单个完整协议字段及与它同次到达的终态。 */
    struct ExactFieldReadResult final
    {
        /** @brief 字段完整后同次返回的终态；无终态时为空。 */
        std::optional<Prism::Fault::Failure> Terminal;
    };

    /** @brief 已解析的完整会话请求及最后必需字段后的同次终态。 */
    struct SessionRequestReadResult final
    {
        /** @brief 已解析的会话协商请求。 */
        Prism::Mux::SingMux::SessionRequest Request;
        /** @brief 最后字段同次返回的终态。 */
        std::optional<Prism::Fault::Failure> Terminal;
    };

    namespace SessionDetail
    {
        /**
         * @brief 精确读取协议字段并保留同次终态。
         * @param Raw 借用的载体句柄，须保持有效至协程结束。
         * @param[out] Buffer 字段接收缓冲，须保持有效至协程结束。
         * @return 字段完整时返回结果及可能的终态；不完整或读取失败返回错误。
         */
        [[nodiscard]] auto ReadExactField(
            const Prism::SharedIoCarrier &Raw,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<ExactFieldReadResult, Prism::Fault::Failure>>;
    }

    /** @brief 完整 stream request 及最后必需字段之后同次到达的终态。 */
    struct StreamRequestReadResult final
    {
        /** @brief 已解析的子流请求。 */
        StreamRequest Request;
        /** @brief 最后字段同次返回的终态。 */
        std::optional<Prism::Fault::Failure> Terminal;
    };

    /**
     * @brief 将会话前缀和填充标志组成协商结果。
     * @param Prefix 版本与协议字节。
     * @param Padding 是否启用填充。
     * @param Terminal 最后字段同次返回的终态。
     * @return 协议受支持时返回请求；协议字节无效时返回 BadMessage。
     */
    [[nodiscard]] auto MakeSessionRequest(
        const std::array<std::uint8_t, 2> &Prefix,
        bool Padding,
        std::optional<Prism::Fault::Failure> Terminal)
        -> std::expected<SessionRequestReadResult, Prism::Fault::Failure>;

    /**
     * @brief 读取完整会话协商请求。
     * @param Raw 按值持有的入站载体。
     * @return 等待字段读取结束；成功返回请求及同次终态，否则返回错误。
     */
    [[nodiscard]] auto ReadSessionRequest(Prism::SharedIoCarrier Raw)
        -> Net::awaitable<std::expected<SessionRequestReadResult, Prism::Fault::Failure>>;

    /**
     * @brief 读取完整子流请求。
     * @param Raw 按值持有的入站载体。
     * @return 等待字段读取结束；成功返回请求及同次终态，否则返回错误。
     */
    [[nodiscard]] auto ReadStreamRequest(Prism::SharedIoCarrier Raw)
        -> Net::awaitable<std::expected<StreamRequestReadResult, Prism::Fault::Failure>>;

} // namespace Prism::Mux::Detail::SingMux
