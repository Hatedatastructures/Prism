/**
 * @file Doh.hpp
 * @brief DoH 传输的公共配置与连接接口。
 */
#pragma once

#include <Prism/Net/Dns/Config.hpp>
#include <Prism/Net/Dns/TryExpiry.hpp>
#include <Prism/Net/Dns/Transport.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace Prism::Network::Dns
{
    namespace Net = boost::asio;

    /** @brief DoH 传输构造选项；deadline 由每次操作绝对时刻传入。 */
    struct DohOptions
    {
        /** @brief 连接与超时定时器的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 连接期间共享持有的非空 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> Context;
        /** @brief HTTP POST 请求路径。 */
        std::string HttpPath;
        /** @brief HTTP Host 头的值。 */
        std::string HostHeader;
    };

    namespace Detail
    {
        struct DohState;
    }

    /** @brief DoH 传输；满足 DNS TransportLink 与 PoolableTransport。 */
    class Doh
    {
    public:
        /**
         * @brief 接收 DoH 传输配置。
         * @param Options 按值接管的执行器、TLS 上下文和 HTTP 选项。
         */
        explicit Doh(DohOptions Options);

        /**
         * @brief 建立 TCP 和 TLS 连接。
         * @param Endpoint 上游端点；返回 awaitable 前复制。
         * @param ServerConfig SNI 和证书校验选项；返回 awaitable 前复制。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待建连结束后返回错误码；成功时为空，到期时报告超时。
         */
        [[nodiscard]] auto Connect(const Net::ip::tcp::endpoint& Endpoint, const Server& ServerConfig,
                                   Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 发送携带 DNS 报文的 HTTP/1.1 POST。
         * @param Wire 借用至写操作完成的 DNS 报文。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待写入结束后返回错误码；成功时为空，到期时报告超时。
         */
        [[nodiscard]] auto Send(std::span<const std::uint8_t> Wire, Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 读取并校验 HTTP 响应。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待接收结束后返回去掉 framing 的 DNS body，或传输、报文错误。
         */
        [[nodiscard]] auto Receive(Detail::TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::vector<std::uint8_t>>>;

        /**
         * @brief 查询底层 TCP 流是否打开。
         * @return 套接字打开时为 true，否则为 false；不保证对端仍可用。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool;

        /** @brief 关闭底层 TCP 流并作废已排队的 deadline 回调。 */
        auto Close()
            -> void;

    private:
        /** @brief DoH 连接及操作使用的共享状态。 */
        std::shared_ptr<Detail::DohState> State_;
    };

    static_assert(TransportLink<Doh> && PoolableTransport<Doh>);
} // namespace Prism::Network::Dns
