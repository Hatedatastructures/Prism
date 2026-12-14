/**
 * @file TcpLink.hpp
 * @brief 使用两字节长度前缀且可入池的 DNS TCP 传输。
 * @note 建连与帧收发共享绝对 deadline；socket 和定时器由共享状态拥有。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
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
     * @class TcpLink
     * @brief TCP 帧传输（2 字节长度前缀，可入池）
     */
    class TcpLink
    {
    public:
        /**
         * @brief 创建 TCP 传输。
         * @param Executor 套接字与定时器使用的执行器。
         */
        explicit TcpLink(Net::any_io_executor Executor) : State_(std::make_shared<State>(Executor))
        {
        }

        /**
         * @brief 建立到上游的 TCP 连接。
         * @param Endpoint 上游端点，须保持有效至协程结束。
         * @param 2 本传输不使用的服务器配置。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待连接结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Connect(const Net::ip::tcp::endpoint& Endpoint, const Server& /*ServerConfig*/,
            const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_;
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            boost::system::error_code ErrorCode;
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Connection->Sock.async_connect(Endpoint,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (!ErrorCode)
            {
                boost::system::error_code Ignore;
                Connection->Sock.set_option(Net::ip::tcp::no_delay(true), Ignore);
                Connection->Sock.set_option(Net::socket_base::keep_alive(true), Ignore);
            }
            co_return Scope.Map(ErrorCode);
        }

        /**
         * @brief 发送带长度前缀的 DNS 查询帧。
         * @param Wire 借用的查询报文，须保持有效且不变至发送完成。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待发送结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Send(std::span<const std::uint8_t> Wire, const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_;
            const auto FrameResult = Detail::MakeTcpFrame(Wire);
            if (!FrameResult)
            {
                co_return FrameResult.error();
            }
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            const auto& Frame = *FrameResult;
            boost::system::error_code ErrorCode;
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Net::async_write(Connection->Sock, Net::buffer(Frame),
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            co_return Scope.Map(ErrorCode);
        }

        /**
         * @brief 接收带长度前缀的 DNS 应答帧。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待接收结束，返回应答字节或错误；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Receive(const Detail::TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::vector<std::uint8_t>>>
        {
            const auto Connection = State_;
            if (Deadline.Expired())
            {
                co_return std::unexpected(make_error_code(Error::Timeout));
            }
            boost::system::error_code ErrorCode;
            {
                const Detail::DeadlineScope<State> Scope(Connection, Deadline);
                std::array<std::uint8_t, 2> LengthBytes{};
                co_await Net::async_read(Connection->Sock, Net::buffer(LengthBytes),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                ErrorCode = Scope.Map(ErrorCode);
                if (!ErrorCode)
                {
                    const auto Length = static_cast<std::size_t>((LengthBytes[0] << 8) | LengthBytes[1]);
                    if (Length == 0 || Length > Detail::MaxFrameBytes)
                    {
                        co_return std::unexpected(
                            boost::system::errc::make_error_code(boost::system::errc::bad_message));
                    }
                    std::vector<std::uint8_t> Body(Length);
                    co_await Net::async_read(Connection->Sock, Net::buffer(Body),
                        Net::redirect_error(Net::use_awaitable, ErrorCode));
                    ErrorCode = Scope.Map(ErrorCode);
                    if (!ErrorCode)
                    {
                        co_return Body;
                    }
                }
            }
            co_return std::unexpected(ErrorCode);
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

            /** @brief 当前连接使用的 TCP 套接字。 */
            Net::ip::tcp::socket Sock;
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

    static_assert(TransportLink<TcpLink> && PoolableTransport<TcpLink>);

} // namespace Prism::Network::Dns
