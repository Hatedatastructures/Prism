/**
 * @file Fallback.cpp
 * @brief Reality 认证失败后的伪装目标回落转发会话实现。
 */
#include <Prism/Protocols/Reality.hpp>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace Prism::Reality
{
    namespace
    {
        /**
         * @brief 准备载体准入所有权并退休传输。
         * @param Transport 按值接管的载体句柄，可为空。
         * @param Cause 按值接收的关闭原因。
         * @return 退休尝试完成后返回失败原因。
         */
        [[nodiscard]] auto RetireTransport(Prism::SharedIoTransport Transport, Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (!Transport)
            {
                co_return Cause;
            }
            auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(std::move(Transport));
            if (!Prepared)
            {
                co_return Cause;
            }
            co_return co_await Prepared->Retire(Cause);
        }

        /**
         * @brief 转发单方向回落载荷并在 EOF 或错误时半关闭/取消对端。
         * @param Source 源载体。
         * @param Sink 目标载体。
         * @param FirstError 记录双向首个传输错误的共享槽位。
         * @return 等待该方向转发结束。
         */
        [[nodiscard]] auto PumpFallbackDirection(Prism::SharedIoTransport Source,
            Prism::SharedIoTransport Sink, std::shared_ptr<std::optional<Prism::Fault::Failure>> FirstError)
            -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 16384> Buffer{};
            while (Source && Sink)
            {
                const auto Read = co_await Source->ReadSome(
                    std::as_writable_bytes(std::span<std::uint8_t>(Buffer)));
                if (Read.Bytes > 0U)
                {
                    const auto Written = co_await Prism::Protocol::Common::WriteAllIo(Sink,
                        std::span<const std::uint8_t>(Buffer.data(), Read.Bytes));
                    if (Written.Failure.Failed())
                    {
                        if (FirstError && !FirstError->has_value())
                        {
                            *FirstError = Written.Failure;
                        }
                        (void)Source->Cancel();
                        (void)Sink->Cancel();
                        co_return;
                    }
                }
                if (Read.Failure.Failed())
                {
                    if (Read.Failure.Code == Prism::Fault::Code::Eof)
                    {
                        (void)co_await Sink->WriteShutdown();
                    }
                    else
                    {
                        if (FirstError && !FirstError->has_value())
                        {
                            *FirstError = Read.Failure;
                        }
                        (void)Source->Cancel();
                        (void)Sink->Cancel();
                    }
                    co_return;
                }
            }
        }

        /**
         * @brief 超时或中止时取消双向回落载体。
         * @param WeakIn 入站载体弱引用。
         * @param WeakOut 出站载体弱引用。
         */
        auto CancelFallbackTransports(const std::weak_ptr<Prism::IoTransport>& WeakIn,
            const std::weak_ptr<Prism::IoTransport>& WeakOut) noexcept
            -> void
        {
            if (const auto LockedIn = WeakIn.lock())
            {
                (void)LockedIn->Cancel();
            }
            if (const auto LockedOut = WeakOut.lock())
            {
                (void)LockedOut->Cancel();
            }
        }

        /**
         * @brief 在截止时刻前向伪装目标发起拨号。
         * @param Dial 拨号回调。
         * @param Expiry 绝对截止时刻。
         * @return 成功返回出站载体，超时或拨号失败返回故障。
         */
        [[nodiscard]] auto DialWithDeadline(const FallbackDialFn& Dial,
            const std::chrono::steady_clock::time_point Expiry)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            const auto Executor = co_await Net::this_coro::executor;
            bool DialTimedOut = false;
            Net::steady_timer DialDeadline(Executor);
            DialDeadline.expires_at(Expiry);
            auto WaitDialDeadline = [&]() -> Net::awaitable<void>
            {
                boost::system::error_code Ignored;
                co_await DialDeadline.async_wait(Net::redirect_error(Net::use_awaitable, Ignored));
                if (!Ignored)
                {
                    DialTimedOut = true;
                }
            };
            using Net::experimental::awaitable_operators::operator||;
            auto DialOutcome = co_await (Dial() || WaitDialDeadline());
            DialDeadline.cancel();
            if (DialTimedOut || DialOutcome.index() != 0U)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
            }
            auto& Dialed = std::get<0>(DialOutcome);
            if (!Dialed)
            {
                co_return std::unexpected(Dialed.error());
            }
            if (!*Dialed)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError});
            }
            co_return std::move(*Dialed);
        }
    } // namespace

    auto RunFallback(FallbackRequest Request)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto FailureCause = Request.Cause;
        if (!Request.Inbound || !Request.Dial || Request.ClientHelloRecord.empty())
        {
            co_return co_await RetireTransport(std::move(Request.Inbound), FailureCause);
        }

        const auto Executor = co_await Net::this_coro::executor;
        const auto Expiry = std::chrono::steady_clock::now() + Request.Timeout;
        auto OutboundResult = co_await DialWithDeadline(Request.Dial, Expiry);
        if (!OutboundResult)
        {
            co_return co_await RetireTransport(std::move(Request.Inbound), OutboundResult.error());
        }
        auto Outbound = std::move(*OutboundResult);

        const auto TimedOut = std::make_shared<bool>(false);
        const auto FirstError = std::make_shared<std::optional<Prism::Fault::Failure>>();
        Net::steady_timer Deadline(Executor);
        Deadline.expires_at(Expiry);
        Deadline.async_wait(
            [WeakIn = std::weak_ptr<Prism::IoTransport>(Request.Inbound),
                WeakOut = std::weak_ptr<Prism::IoTransport>(Outbound),
                TimedOut](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    *TimedOut = true;
                }
                CancelFallbackTransports(WeakIn, WeakOut);
            });

        const auto InitialWrite =
            co_await Prism::Protocol::Common::WriteAllIo(Outbound, Request.ClientHelloRecord);
        if (InitialWrite.Failure.Failed())
        {
            if (*TimedOut)
            {
                FailureCause = Prism::Fault::Failure{Prism::Fault::Code::Timeout};
            }
            else
            {
                FailureCause = InitialWrite.Failure;
            }
        }
        else
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_await (PumpFallbackDirection(Request.Inbound, Outbound, FirstError) &&
                PumpFallbackDirection(Outbound, Request.Inbound, FirstError));
            if (*TimedOut)
            {
                FailureCause = Prism::Fault::Failure{Prism::Fault::Code::Timeout};
            }
            else if (FirstError->has_value())
            {
                FailureCause = **FirstError;
            }
        }
        Deadline.cancel();
        (void)co_await RetireTransport(std::move(Outbound), FailureCause);
        co_return co_await RetireTransport(std::move(Request.Inbound), FailureCause);
    }
} // namespace Prism::Reality
