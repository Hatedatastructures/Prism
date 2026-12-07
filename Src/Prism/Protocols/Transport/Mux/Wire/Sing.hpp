/**
 * @file Sing.hpp
 * @brief sing-mux 会话引导、请求解析与服务端响应契约。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/SingMux/ServerStream.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Mux::Detail::SingMux
{

    /** @brief 解析得到的 sing-mux 会话引导字段。 */
    struct Bootstrap final
    {
        /** @brief 请求携带的版本字节。 */
        std::uint8_t Version{0};
        /** @brief 请求携带的协议字节。 */
        std::uint8_t Protocol{0};
        /** @brief 引导字段和填充占用的字节数。 */
        std::size_t Consumed{0};
    };

    /** @brief 解析得到的 sing-mux 子流请求。 */
    struct StreamRequest final
    {
        /** @brief 子流转发目标。 */
        Prism::Network::Target Target;
        /** @brief 请求携带的标志位。 */
        std::uint16_t Flags{0};
        /** @brief 是否设置 UDP 标志。 */
        bool Udp{false};
        /** @brief 是否设置包地址标志。 */
        bool PacketAddress{false};
        /** @brief 请求占用的字节数。 */
        std::size_t Consumed{0};
    };

    /**
     * @brief 解析会话引导字段及可选填充。
     * @param Data 待解析的字节，调用期间保持有效。
     * @return 成功返回解析字段；数据不足时返回 NeedMore。
     */
    [[nodiscard]] auto ParseBootstrap(std::span<const std::byte> Data)
        -> std::expected<Bootstrap, Prism::Error>;

    /**
     * @brief 解析子流标志和目标地址。
     * @param Data 待解析的字节，调用期间保持有效。
     * @return 成功返回子流请求；数据不足或地址无效时返回对应错误。
     */
    [[nodiscard]] auto ParseStreamRequest(std::span<const std::byte> Data)
        -> std::expected<StreamRequest, Prism::Error>;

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
        [[nodiscard]] auto ReadExactField(const Prism::SharedIoTransport& Raw, std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<ExactFieldReadResult, Prism::Fault::Failure>>;
    } // namespace SessionDetail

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
    [[nodiscard]] auto MakeSessionRequest(const std::array<std::uint8_t, 2>& Prefix, bool Padding,
        std::optional<Prism::Fault::Failure> Terminal)
        -> std::expected<SessionRequestReadResult, Prism::Fault::Failure>;

    /**
     * @brief 读取完整会话协商请求。
     * @param Raw 按值持有的入站载体。
     * @return 等待字段读取结束；成功返回请求及同次终态，否则返回错误。
     */
    [[nodiscard]] auto ReadSessionRequest(Prism::SharedIoTransport Raw)
        -> Net::awaitable<std::expected<SessionRequestReadResult, Prism::Fault::Failure>>;

    /**
     * @brief 读取完整子流请求。
     * @param Raw 按值持有的入站载体。
     * @return 等待字段读取结束；成功返回请求及同次终态，否则返回错误。
     */
    [[nodiscard]] auto ReadStreamRequest(Prism::SharedIoTransport Raw)
        -> Net::awaitable<std::expected<StreamRequestReadResult, Prism::Fault::Failure>>;

} // namespace Prism::Mux::Detail::SingMux
