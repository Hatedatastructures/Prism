/**
 * @file TlsLink.hpp
 * @brief 可入池的 DoT 传输及 DoH 复用的 TLS 字节流读写。
 * @note 建连设置 SNI；证书校验策略由上层的 TLS context 决定。收发共用绝对 deadline。
 */

#pragma once

#include <Prism/Network/Dns/Detail/Deadline.hpp>
#include <Prism/Network/Dns/Detail/Message/Wire.hpp>
#include <Prism/Network/Dns/Upstream/Transport.hpp>

#include <boost/asio.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Network::Dns
{

    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;

    namespace Detail
    {
        /** @brief TLS 任意长度读取；字节和终态可在同次完成中共存。 */
        struct TlsReadResult final
        {
            /** @brief 本次读取交付的字节数。 */
            std::size_t Bytes{0};
            /** @brief 同次读取的底层错误，成功时为空。 */
            boost::system::error_code Failure;
        };

        /** @brief 定长读取完成情况。 */
        enum class ExactReadState : std::uint8_t
        {
            /** @brief 已读满且没有错误。 */
            Complete,
            /** @brief 已读满并同时收到可消费的连接终态。 */
            CompleteWithTerminal,
            /** @brief 字节数不符或遇到取消、超时等失败。 */
            Failed
        };

        /** @brief 记录定长读取的实际字节数和底层错误。 */
        struct ExactRead final
        {
            /** @brief 已读取字节数。 */
            std::size_t Bytes{0};
            /** @brief 读取交付的底层错误。 */
            boost::system::error_code Failure;
        };

        /** @brief 保存定长读取分类及相应错误。 */
        struct ExactReadOutcome final
        {
            /** @brief 本次读取的分类。 */
            ExactReadState State{ExactReadState::Failed};
            /** @brief 失败或同次终态对应的错误。 */
            boost::system::error_code Failure;
        };

        /**
         * @brief 按字节数和错误分类定长读取。
         * @param Read 实际字节数和底层错误。
         * @param ExpectedBytes 期待读取的字节数。
         * @return 完整、完整但带终态或失败的分类及错误。
         * @note 取消与超时始终按失败处理。
         */
        [[nodiscard]] inline auto ClassifyExactRead(const ExactRead Read,
            const std::size_t ExpectedBytes) noexcept
            -> ExactReadOutcome
        {
            if (Read.Bytes == ExpectedBytes)
            {
                if (!Read.Failure)
                {
                    return {ExactReadState::Complete, {}};
                }
                if (Read.Failure != Net::error::operation_aborted && Read.Failure != Net::error::timed_out &&
                    Read.Failure != make_error_code(Error::Canceled) &&
                    Read.Failure != make_error_code(Error::Timeout))
                {
                    return {ExactReadState::CompleteWithTerminal, Read.Failure};
                }
            }
            if (Read.Failure)
            {
                return {ExactReadState::Failed, Read.Failure};
            }
            return {ExactReadState::Failed,
                boost::system::errc::make_error_code(boost::system::errc::bad_message)};
        }

        /** @brief 保存 DNS 帧体读取的数据、进度和错误。 */
        struct DnsFrameBodyRead final
        {
            /** @brief 读取帧体的拥有型缓冲。 */
            std::vector<std::uint8_t> Body;
            /** @brief 已读取的帧体字节数。 */
            std::size_t Bytes{0};
            /** @brief 同次读取的底层错误。 */
            boost::system::error_code Failure;
        };

        /**
         * @brief 按读取结果交付帧体，必要时退休连接。
         * @tparam Retire 连接退休回调类型。
         * @param Read 按值接收的帧体、读取字节数和错误。
         * @param RetireLink 完整帧与远端终态同时出现时调用的退休回调。
         * @return 完整帧体，或读取未完成、取消及超时的错误。
         */
        template <typename Retire>
        [[nodiscard]] inline auto FinishDnsFrameBody(DnsFrameBodyRead Read, Retire RetireLink)
            -> EcResult<std::vector<std::uint8_t>>
        {
            const auto Outcome = ClassifyExactRead(ExactRead{Read.Bytes, Read.Failure}, Read.Body.size());
            if (Outcome.State == ExactReadState::CompleteWithTerminal)
            {
                RetireLink();
                return std::move(Read.Body);
            }
            if (Outcome.State == ExactReadState::Failed)
            {
                return std::unexpected(Outcome.Failure);
            }
            return std::move(Read.Body);
        }
    } // namespace Detail

    /**
     * @class TlsLink
     * @brief 可入池的 DoT 帧传输及 TLS 字节流。
     * @note 调用方须保活本对象至异步操作结束。
     */
    class TlsLink
    {
    public:
        /**
         * @brief 创建 DoT 传输。
         * @param Executor 流与定时器使用的执行器。
         * @param Context 共享 TLS 上下文，建连前须非空。
         */
        TlsLink(Net::any_io_executor Executor, std::shared_ptr<Ssl::context> Context)
            : State_(std::make_shared<State>(Executor)), Ctx_(std::move(Context))
        {
        }

        /**
         * @brief 建立 TLS 连接并完成握手。
         * @param Endpoint 上游端点，须保持有效至协程结束。
         * @param ServerConfig 借用的 SNI 与证书校验策略，须保持有效至协程结束。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待建连和握手结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto Connect(const Net::ip::tcp::endpoint& Endpoint, const Server& ServerConfig,
            const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_;
            const auto Context = Ctx_; // 共享上下文在挂起后仍由本地 owner 保持
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            boost::system::error_code ErrorCode;
            Connection->Stream.emplace(Connection->Executor, *Context);
            std::string SniName = ServerConfig.Address;
            if (!ServerConfig.Hostname.empty())
            {
                SniName = ServerConfig.Hostname;
            }
            SSL_set_tlsext_host_name(Connection->Stream->native_handle(), SniName.c_str());
            if (!ServerConfig.SkipCertCheck)
            {
                Connection->Stream->set_verify_callback(Ssl::host_name_verification(SniName), ErrorCode);
                if (ErrorCode)
                {
                    co_return ErrorCode;
                }
            }
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Connection->Stream->lowest_layer().async_connect(Endpoint,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (!ErrorCode)
            {
                boost::system::error_code Ignore;
                Connection->Stream->lowest_layer().set_option(Net::ip::tcp::no_delay(true), Ignore);
                Connection->Stream->lowest_layer().set_option(Net::socket_base::keep_alive(true), Ignore);
                co_await Connection->Stream->async_handshake(Ssl::stream_base::client,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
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
            const auto FrameResult = Detail::MakeTcpFrame(Wire);
            if (!FrameResult)
            {
                co_return FrameResult.error();
            }
            co_return co_await WriteAll(std::span<const std::uint8_t>(*FrameResult), Deadline);
        }

        /**
         * @brief 接收带长度前缀的 DNS 应答帧。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待接收结束，返回应答字节或错误；截止时间到期返回 Timeout。
         * @note 调用前须成功建立 TLS 连接。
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
                const auto LengthReadBytes = co_await Net::async_read(*Connection->Stream,
                    Net::buffer(LengthBytes), Net::redirect_error(Net::use_awaitable, ErrorCode));
                ErrorCode = Scope.Map(ErrorCode);
                const auto LengthRead = Detail::ClassifyExactRead(
                    Detail::ExactRead{LengthReadBytes, ErrorCode}, LengthBytes.size());
                if (LengthRead.State == Detail::ExactReadState::Complete)
                {
                    const auto Length = static_cast<std::size_t>((LengthBytes[0] << 8) | LengthBytes[1]);
                    if (Length == 0 || Length > Detail::MaxFrameBytes)
                    {
                        co_return std::unexpected(
                            boost::system::errc::make_error_code(boost::system::errc::bad_message));
                    }
                    std::vector<std::uint8_t> Body(Length);
                    const auto BodyReadBytes = co_await Net::async_read(*Connection->Stream,
                        Net::buffer(Body), Net::redirect_error(Net::use_awaitable, ErrorCode));
                    ErrorCode = Scope.Map(ErrorCode);
                    co_return Detail::FinishDnsFrameBody(
                        Detail::DnsFrameBodyRead{std::move(Body), BodyReadBytes, ErrorCode},
                        [this] { Close(); });
                }
                co_return std::unexpected(LengthRead.Failure);
            }
            co_return std::unexpected(ErrorCode);
        }

        /**
         * @brief 读取一部分 TLS 字节，供 DoH 分块读取使用。
         * @param[out] Buffer 接收缓冲，须保持有效至读取完成。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待读取结束，返回字节数和错误；两者可同时存在，截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto ReadSome(std::span<std::uint8_t> Buffer, const Detail::TryExpiry Deadline)
            -> Net::awaitable<Detail::TlsReadResult>
        {
            const auto Connection = State_;
            if (!Connection->Stream)
            {
                co_return Detail::TlsReadResult{0, make_error_code(Error::NotOpen)};
            }
            if (Deadline.Expired())
            {
                co_return Detail::TlsReadResult{0, make_error_code(Error::Timeout)};
            }
            std::size_t Count = 0;
            boost::system::error_code ErrorCode;
            {
                const Detail::DeadlineScope<State> Scope(Connection, Deadline);
                Count = co_await Connection->Stream->async_read_some(Net::buffer(Buffer),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                ErrorCode = Scope.Map(ErrorCode);
            }
            co_return Detail::TlsReadResult{Count, ErrorCode};
        }

        /**
         * @brief 写入整段 TLS 字节，供 DoT 帧和 DoH 请求使用。
         * @param Data 借用的输入，须保持有效且不变至写入完成。
         * @param Deadline 本次尝试的绝对截止时刻。
         * @return 等待写入结束，返回错误码；截止时间到期返回 Timeout。
         */
        [[nodiscard]] auto WriteAll(std::span<const std::uint8_t> Data, const Detail::TryExpiry Deadline)
            -> Net::awaitable<boost::system::error_code>
        {
            const auto Connection = State_;
            if (!Connection->Stream)
            {
                co_return make_error_code(Error::NotOpen);
            }
            if (Deadline.Expired())
            {
                co_return make_error_code(Error::Timeout);
            }
            boost::system::error_code ErrorCode;
            const Detail::DeadlineScope<State> Scope(Connection, Deadline);
            co_await Net::async_write(*Connection->Stream, Net::buffer(Data),
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            co_return Scope.Map(ErrorCode);
        }

        /**
         * @brief 查询底层 TCP 流是否仍打开。
         * @return 流存在且套接字打开时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool
        {
            const auto& Stream = State_->Stream;
            if (!Stream)
            {
                return false;
            }
            return Stream->lowest_layer().is_open();
        }

        /** @brief 关闭底层 TCP 流并作废已排队的截止回调，忽略关闭错误。 */
        auto Close()
            -> void
        {
            const auto Connection = State_;
            Detail::DisarmDeadline(Connection);
            if (Connection->Stream)
            {
                boost::system::error_code Ignore;
                Connection->Stream->lowest_layer().close(Ignore);
            }
        }

    private:
        /** @brief 连接真实 owner：TLS 流与 deadline 定时器同生命周期。 */
        struct State final
        {
            /**
             * @brief 创建使用指定执行器的连接状态。
             * @param Executor 流与截止定时器使用的执行器。
             */
            explicit State(const Net::any_io_executor& Executor) : Executor(Executor), Deadline(Executor)
            {
            }

            /** @brief 创建流和截止定时器时使用的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 建连时创建的 TLS 流。 */
            std::optional<Ssl::stream<Net::ip::tcp::socket>> Stream;
            /** @brief 跟踪截止定时器及其代次。 */
            Detail::DeadlineState Deadline;

            /**
             * @brief 在截止时间到期时取消已创建流的在途操作。
             * @param[out] Ignore 流存在时接收取消操作的错误码。
             */
            auto CancelPending(boost::system::error_code& Ignore)
                -> void
            {
                if (Stream)
                {
                    Stream->lowest_layer().cancel(Ignore);
                }
            }
        };

        /** @brief 异步操作共享持有的连接状态。 */
        std::shared_ptr<State> State_;
        /** @brief 建连期间共享持有的 TLS 上下文。 */
        std::shared_ptr<Ssl::context> Ctx_;
    };

    static_assert(TransportLink<TlsLink> && PoolableTransport<TlsLink>);

} // namespace Prism::Network::Dns
