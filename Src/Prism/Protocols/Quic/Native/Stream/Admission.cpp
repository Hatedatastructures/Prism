/**
 * @file Admission.cpp
 * @brief 原生 QUIC 双向与单向流的显式准入结果。
 * @details 区分关闭、尚未就绪、角色错误与 ngtcp2 原生失败；成功结果总持有真实流 owner。
 */
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>
#include <Prism/Protocols/Quic/Native/Stream/Detail/Admission.hpp>
#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <optional>
#include <string>
#include <system_error>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <ngtcp2/ngtcp2.h>
#include <utility>

namespace Prism::Quic::Detail
{
    namespace
    {
        class NativeNgTcp2ErrorCategory final : public std::error_category
        {
        public:
            [[nodiscard]] auto name() const noexcept -> const char * override
            {
                return "ngtcp2";
            }

            [[nodiscard]] auto message(const int Value) const -> std::string override
            {
                const auto *Text = ngtcp2_strerror(Value);
                if (Text)
                {
                    return Text;
                }
                return "unknown ngtcp2 error";
            }
        };

    }

    [[nodiscard]] auto NgTcp2ErrorCategory() noexcept
        -> const std::error_category &
    {
        static const NativeNgTcp2ErrorCategory Category;
        return Category;
    }

    [[nodiscard]] auto NgTcp2IoFailure(const int NativeValue) noexcept
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::Code::IoError,
                std::error_code{NativeValue, NgTcp2ErrorCategory()}};
    }

    [[nodiscard]] auto StreamCanceled(const std::error_code Native) noexcept
        -> Prism::Fault::Failure
    {
        if (!Native)
        {
            return {Prism::Fault::Code::Canceled};
        }
        return {Prism::Fault::Code::Canceled, Native};
    }

    [[nodiscard]] auto StreamBlocked() noexcept -> Prism::Fault::Failure
    {
        return {Prism::Fault::Code::Blocked};
    }

    [[nodiscard]] auto NgTcp2Failure(const int NativeValue) noexcept
        -> Prism::Fault::Failure
    {
        auto Code = Prism::Fault::Code::IoError;
        if (NativeValue == NGTCP2_ERR_STREAM_ID_BLOCKED)
        {
            Code = Prism::Fault::Code::WouldBlock;
        }
        else if (NativeValue == NGTCP2_ERR_NOBUF)
        {
            Code = Prism::Fault::Code::ResourceUnavailable;
        }
        return {Code, std::error_code{NativeValue, NgTcp2ErrorCategory()}};
    }

    auto NativeConnection::AbandonOpenedStream(const std::int64_t StreamId)
        -> std::optional<Prism::Fault::Failure>
    {
        if (!Conn_)
        {
            return {};
        }
        const auto NativeResult = ngtcp2_conn_shutdown_stream(Conn_, 0, StreamId, 0);
        if (NativeResult != 0)
        {
            CloseOnExecutor();
            return NgTcp2Failure(NativeResult);
        }
        QueueFlush();
        return {};
    }

    /** @brief 在连接执行器上完成流准入，并保留跨执行器取消与原生错误。 */
    [[nodiscard]] static auto RunStreamOnExecutor(Net::any_io_executor Executor,
        Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>> Work)
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(StreamCanceled());
        try
        {
            co_return co_await Net::co_spawn(Executor, std::move(Work), Net::use_awaitable);
        }
        catch (const boost::system::system_error &Error)
        {
            const auto Native = static_cast<std::error_code>(Error.code());
            co_return std::unexpected(Cancellation.cancelled() != Net::cancellation_type::none
                ? StreamCanceled(Native) : Prism::Fault::FromNative(Native));
        }
        catch (const std::system_error &Error)
        {
            co_return std::unexpected(Cancellation.cancelled() != Net::cancellation_type::none
                ? StreamCanceled(Error.code()) : Prism::Fault::FromNative(Error.code()));
        }
        catch (const std::bad_alloc &)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto NativeConnection::OpenStream(const bool Unidirectional)
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        OperationReservation Reservation{Self};
        if (!Reservation) co_return std::unexpected(StreamCanceled());
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await RunStreamOnExecutor(Executor_, Self->OpenStream(Unidirectional));
        }
        if (NativeCallbackDepth_ != 0) co_await Net::post(Executor_, Net::use_awaitable);
        if (Closed_ || !Conn_)
        {
            co_return std::unexpected(StreamCanceled());
        }
        if (!Unidirectional && Role_ != Role::Client)
        {
            co_return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::InvalidArgument});
        }
        if (!HandshakeSignaled_)
        {
            co_return std::unexpected(StreamBlocked());
        }
        if (!HandshakeResult_)
        {
            co_return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::TlsHsfail});
        }

        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(StreamCanceled());
        const auto PermitError = co_await WaitForWritePermit(Cancellation.slot());
        if (PermitError)
        {
            const auto Native = static_cast<std::error_code>(PermitError);
            if (Closed_)
            {
                co_return std::unexpected(StreamCanceled(Native));
            }
            co_return std::unexpected(Prism::Fault::FromNative(Native));
        }
        WritePermitRelease PermitRelease{WritePermit_};
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(StreamCanceled());
        if (Closed_ || !Conn_)
        {
            co_return std::unexpected(StreamCanceled());
        }

        std::int64_t StreamId = -1;
        auto NativeResult = 0;
        if (Unidirectional)
        {
            NativeResult = ngtcp2_conn_open_uni_stream(Conn_, &StreamId, nullptr);
        }
        else
        {
            NativeResult = ngtcp2_conn_open_bidi_stream(Conn_, &StreamId, nullptr);
        }
        if (NativeResult != 0)
        {
            co_return std::unexpected(NgTcp2Failure(NativeResult));
        }

        try
        {
            auto Made = MakeStream(StreamId, false, Unidirectional);
            if (!Made)
            {
                const auto AbandonFailure = AbandonOpenedStream(StreamId);
                if (AbandonFailure)
                {
                    co_return std::unexpected(*AbandonFailure);
                }
                co_return std::unexpected(Made.error());
            }
            if (!*Made)
            {
                const auto AbandonFailure = AbandonOpenedStream(StreamId);
                if (AbandonFailure)
                {
                    co_return std::unexpected(*AbandonFailure);
                }
                co_return std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::ProtocolError});
            }
            co_return *Made;
        }
        catch (...)
        {
            const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(
                std::current_exception());
            const auto AbandonFailure = AbandonOpenedStream(StreamId);
            if (AbandonFailure)
            {
                co_return std::unexpected(*AbandonFailure);
            }
            co_return std::unexpected(Failure);
        }
    }

    auto NativeConnection::OpenBidirectionalStream()
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        co_return co_await OpenStream(false);
    }

    auto NativeConnection::OpenUnidirectionalStream()
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        co_return co_await OpenStream(true);
    }

    auto NativeConnection::AcceptBidirectionalStream()
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        OperationReservation Reservation{Self};
        if (!Reservation) co_return std::unexpected(StreamCanceled());
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await RunStreamOnExecutor(Executor_, Self->AcceptBidirectionalStream());
        }
        if (NativeCallbackDepth_ != 0) co_await Net::post(Executor_, Net::use_awaitable);
        if (Role_ != Role::Server)
        {
            co_return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::InvalidArgument});
        }
        while (true)
        {
            if (Closed_)
            {
                co_return std::unexpected(StreamCanceled());
            }
            if (!IncomingStreams_.empty())
            {
                auto State = std::move(IncomingStreams_.front());
                IncomingStreams_.pop_front();
                const auto StreamId = State->Id;
                try
                {
                    auto Provider = std::make_shared<NativeStream>(weak_from_this(), std::move(State));
                    co_return SharedStreamProvider{std::move(Provider)};
                }
                catch (...)
                {
                    const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(
                        std::current_exception());
                    const auto AbandonFailure = AbandonOpenedStream(StreamId);
                    if (AbandonFailure)
                    {
                        co_return std::unexpected(*AbandonFailure);
                    }
                    co_return std::unexpected(Failure);
                }
            }
            boost::system::error_code NotifyError;
            co_await IncomingNotify_.async_receive(Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError)
            {
                const auto Native = static_cast<std::error_code>(NotifyError);
                if (Closed_)
                {
                    co_return std::unexpected(StreamCanceled(Native));
                }
                co_return std::unexpected(Prism::Fault::FromNative(Native));
            }
        }
    }

    auto NativeConnection::AcceptUnidirectionalStream()
        -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        OperationReservation Reservation{Self};
        if (!Reservation) co_return std::unexpected(StreamCanceled());
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await RunStreamOnExecutor(Executor_, Self->AcceptUnidirectionalStream());
        }
        if (NativeCallbackDepth_ != 0) co_await Net::post(Executor_, Net::use_awaitable);
        while (true)
        {
            if (Closed_)
            {
                co_return std::unexpected(StreamCanceled());
            }
            if (!IncomingUnidirectionalStreams_.empty())
            {
                auto State = std::move(IncomingUnidirectionalStreams_.front());
                IncomingUnidirectionalStreams_.pop_front();
                const auto StreamId = State->Id;
                try
                {
                    auto Provider = std::make_shared<NativeStream>(weak_from_this(), std::move(State));
                    co_return SharedStreamProvider{std::move(Provider)};
                }
                catch (...)
                {
                    const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(
                        std::current_exception());
                    const auto AbandonFailure = AbandonOpenedStream(StreamId);
                    if (AbandonFailure)
                    {
                        co_return std::unexpected(*AbandonFailure);
                    }
                    co_return std::unexpected(Failure);
                }
            }
            boost::system::error_code NotifyError;
            co_await IncomingUnidirectionalNotify_.async_receive(
                Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError)
            {
                const auto Native = static_cast<std::error_code>(NotifyError);
                if (Closed_)
                {
                    co_return std::unexpected(StreamCanceled(Native));
                }
                co_return std::unexpected(Prism::Fault::FromNative(Native));
            }
        }
    }
} // namespace Prism::Quic::Detail
