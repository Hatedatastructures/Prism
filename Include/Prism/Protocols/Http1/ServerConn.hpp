/**
 * @file ServerConn.hpp
 * @brief HTTP/1.1 服务端请求与客户端 CONNECT 握手接口。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio/awaitable.hpp>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Http1/Parser.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11
{

    namespace Net = boost::asio;

    /** @brief 不含正文的标准代理响应。 */
    namespace Status
    {
        /** @brief CONNECT 成功响应。 */
        constexpr std::string_view Ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        /** @brief 请求无效响应。 */
        constexpr std::string_view BadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        /** @brief 需要代理认证的响应。 */
        constexpr std::string_view ProxyAuthRequired = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                                                         "Proxy-Authenticate: Basic\r\n"
                                                         "Content-Length: 0\r\n"
                                                         "\r\n";
        /** @brief 上游不可用的响应。 */
        constexpr std::string_view BadGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    } // namespace Status

    /**
     * @brief 向 HTTP 客户端发送完整响应。
     * @param Transport 客户端侧传输的共享句柄。
     * @param Body 完整响应字节，须保持有效且不变至协程完成。
     * @return 等待写入结束；成功表示全部写入，失败返回底层错误或 IoError。
     */
    [[nodiscard]] auto SendResponse(SharedIoCarrier Transport, std::string_view Body)
        -> Net::awaitable<Fault::Failure>;

    /**
     * @brief 保存 HTTP 入站握手及请求预读状态。
     * @details 释放传输时转交预读字节和读取终态。
     */
    class ServerConn
    {
    public:
        /**
         * @brief 持有入站传输并准备请求读取缓冲。
         * @param Transport 底层传输的共享句柄。
         * @param Bytes 创建预读回放传输时使用的字节池。
         */
        explicit ServerConn(
            SharedIoCarrier Transport,
            std::shared_ptr<Prism::Memory::BytePool> Bytes);

        /**
         * @brief 读取并解析完整请求头。
         * @param[out] Request 解析结果；对象须存活至协程结束，其中视图借用本对象的读取缓冲。
         * @return 等待读取结束；成功表示请求头已解析，失败返回解析或读取错误。
         * @details 读失败且预读正文未完整时返回该失败。
         * @note 本对象须存活至协程结束，且读取期间须保持非空传输。
         * @note 请求中的视图在下次读取或本对象销毁前有效。
         */
        [[nodiscard]] auto ReadRequest(HttpRequest& Request)
            -> Net::awaitable<Fault::Failure>;

        /**
         * @brief 发送完整响应。
         * @param Body 响应字节，须保持有效且不变至协程完成。
         * @return 等待写入结束；成功表示全部写入，失败返回底层错误或 IoError。
         */
        [[nodiscard]] auto SendResponse(std::string_view Body)
            -> Net::awaitable<Fault::Failure>;

        /**
         * @brief 移交传输及已预读的隧道数据。
         * @return 底层传输或带预读回放的传输；无传输或回放包装失败时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier;

        /**
         * @brief 过滤代理认证和逐跳头字段并移交普通 HTTP 请求转发流。
         * @return 先交付重写请求头、再转发正文的传输；无传输或请求无法重写时为空。
         * @details 正文按首个消息边界转发。
         */
        [[nodiscard]] auto ReleaseForward()
            -> SharedIoCarrier;

    private:
        /** @brief 入站传输。 */
        SharedIoCarrier Transport_;
        /** @brief 请求头读取缓冲。 */
        std::string Buffer_;
        /** @brief 请求头之后预读的正文或隧道数据。 */
        std::vector<std::byte> Preread_;
        /** @brief 与握手预读字节同次返回的读取终态。 */
        Fault::Failure ReadFailure_;
        /** @brief 最近一次握手解析结果。 */
        HttpRequest Request_{};
        /** @brief 握手阶段读取的原始字节数。 */
        std::size_t Used_{0};
        /** @brief 预读回放使用的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes_;
    };

    /**
     * @brief HTTP/1.1 CONNECT 请求参数。
     * @details 字符串视图须保持有效至发送结束。
     */
    struct ConnectParameters
    {
        /** @brief 非空的底层传输共享句柄。 */
        SharedIoCarrier Transport;
        /** @brief CONNECT 目标主机。 */
        std::string_view Host;
        /** @brief CONNECT 目标端口。 */
        std::uint16_t Port;
        /** @brief 认证头值；为空时不发送认证头。 */
        std::string_view Authorization;
    };

    /**
     * @brief 客户端发送 CONNECT 请求。
     * @param Params 请求参数；传输须非空，字符串视图须保持有效至协程完成。
     * @return 等待请求写入结束；全部写入时成功，否则返回 IoError。
     */
    [[nodiscard]] auto SendConnect(ConnectParameters Params)
        -> Net::awaitable<Fault::Code>;

    /**
     * @brief 发送不带认证头的 HTTP/1.1 CONNECT 请求。
     * @param Transport 非空底层传输的共享句柄。
     * @param Host 目标主机，须保持有效至协程完成。
     * @param Port 目标端口。
     * @return 等待请求写入结束；全部写入时成功，否则返回 IoError。
     */
    [[nodiscard]] auto SendConnect(
        SharedIoCarrier Transport,
        std::string_view Host,
        std::uint16_t Port)
        -> Net::awaitable<Fault::Code>;

    /**
     * @brief 客户端读取响应头并解析状态码。
     * @param[in,out] Transport 非空传输；引用须存活至协程结束，有预读字节时替换为回放传输。
     * @param[out] ErrorCode 接收读取或回放包装错误；须存活至协程结束，开始时清除。
     * @param Bytes 创建预读回放传输时使用的字节池。
     * @return 等待读取结束；返回状态行数值，未能解析或回放包装失败时为零。
     * @details 预读字节及其终态由回放传输按序交付。
     * @note 已解析状态码可与读取错误同时交付。
     */
    [[nodiscard]] auto ReadResponse(
        SharedIoCarrier& Transport,
        std::error_code& ErrorCode,
        std::shared_ptr<Prism::Memory::BytePool> Bytes)
        -> Net::awaitable<int>;

} // namespace Prism::Http11
