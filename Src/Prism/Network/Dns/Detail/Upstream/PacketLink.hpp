/**
 * @file PacketLink.hpp
 * @brief DNS 包传输，单发单收且不入池。
 * @note socket 和 deadline 定时器由共享状态持有，操作使用调用者提供的绝对截止时刻。
 */

#pragma once

#include <Prism/Network/Dns/Detail/Deadline.hpp>
#include <Prism/Network/Dns/Detail/Message/Wire.hpp>
#include <Prism/Network/Dns/Upstream/Transport.hpp>

#include <boost/asio.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Network::Dns
{

    namespace Net = boost::asio;

    /**
     * @class UdpLink
     * @brief 单发单收且不入池的 DNS 包传输。
     */
    class UdpLink
    {
    public:
        /**
         * @brief 创建包传输。
         * @param Executor 套接字与定时器使用的执行器。
         */
        explicit UdpLink(Net::any_io_executor Executor) : State_(std::make_shared<State>(Executor))
        {
        }

        /**
         * @brief 连接 UDP 套接字以过滤非对端包。
         * @param Endpoint 上游端点，须保持有效至协程结束。
         * @param 2 本传输不使用的服务器配置。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待连接结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Connect(const Net::ip::udp::endpoint& Endpoint, const Server& /*ServerConfig*/,
            const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_; // 挂起后只使用共享 owner，不引用 this
            boost::system::error_code ErrorCode;
            boost::system::error_code Ignore;
            Connection->Sock.close(Ignore);
            Connection->Sock.open(Endpoint.protocol(), ErrorCode);
            if (ErrorCode)
            {
                co_return ErrorCode;
            }
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Connection->Sock.async_connect(Endpoint,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            co_return Scope.Map(ErrorCode);
        }

        /**
         * @brief 发送 DNS 查询报文。
         * @param Wire 借用的报文，须保持有效且不变至发送完成。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待发送结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Send(std::span<const std::uint8_t> Wire, const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_;
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            boost::system::error_code ErrorCode;
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Connection->Sock.async_send(Net::buffer(Wire),
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            co_return Scope.Map(ErrorCode);
        }

        /**
         * @brief 完成一次 DNS 收包并在交还结果前关闭本次尝试的 UDP 套接字。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 成功返回应答字节。到期返回 Timeout，收包失败保留首因，否则报告关闭错误。
         * @note 每次连接只接收一次，后续查询须重新连接。转用 TCP 时不再持有 UDP 套接字。
         */
        [[nodiscard]] auto Receive(const Detail::TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::vector<std::uint8_t>>>
        {
            const auto Connection = State_;
            std::array<std::uint8_t, Detail::MaxUdpResponseBytes> Buffer{};
            std::size_t Count = 0;
            boost::system::error_code ErrorCode;
            if (Deadline.Expired())
            {
                ErrorCode = make_error_code(Error::Timeout);
            }
            else
            {
                const Detail::DeadlineScope<State> Scope(Connection, Deadline);
                Count = co_await Connection->Sock.async_receive(Net::buffer(Buffer),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                ErrorCode = Scope.Map(ErrorCode);
            }
            // 已撤销的定时器回调仍可能持有共享状态，句柄在这里独立归还。
            boost::system::error_code CloseError;
            Connection->Sock.close(CloseError);
            if (ErrorCode)
            {
                co_return std::unexpected(ErrorCode);
            }
            if (CloseError)
            {
                co_return std::unexpected(CloseError);
            }
            co_return std::vector<std::uint8_t>(Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
        }

        /**
         * @brief 查询套接字是否仍打开。
         * @return 套接字打开时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool
        {
            return State_->Sock.is_open();
        }

        /** @brief 关闭套接字并作废已排队的截止回调，忽略关闭错误。 */
        auto Close()
            -> void
        {
            const auto Connection = State_;
            Detail::DisarmDeadline(Connection);
            boost::system::error_code Ignore;
            Connection->Sock.close(Ignore);
        }

    private:
        /** @brief 连接真实 owner：socket 与 deadline 定时器同生命周期。 */
        struct State final
        {
            /**
             * @brief 创建共用执行器的套接字和截止状态。
             * @param Executor 两者使用的执行器。
             */
            explicit State(const Net::any_io_executor& Executor) : Sock(Executor), Deadline(Executor)
            {
            }

            /** @brief 当前连接使用的 UDP 套接字。 */
            Net::ip::udp::socket Sock;
            /** @brief 跟踪截止定时器及其代次。 */
            Detail::DeadlineState Deadline;

            /**
             * @brief 在截止时间到期时取消套接字的在途操作。
             * @param[out] Ignore 接收取消操作的错误码。
             */
            auto CancelPending(boost::system::error_code& Ignore)
                -> void
            {
                Sock.cancel(Ignore);
            }
        };

        /** @brief 被操作协程共享持有的连接状态。 */
        std::shared_ptr<State> State_;
    };

    static_assert(TransportLink<UdpLink>);

} // namespace Prism::Network::Dns
