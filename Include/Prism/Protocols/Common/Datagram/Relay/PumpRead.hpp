/**
 * @file PumpRead.hpp
 * @brief 数据报转发输入和回复接收的模板实现。
 */
#pragma once

#include <Prism/Protocols/Common/Datagram/Relay/DgramPump.hpp>

namespace Prism::Protocols
{
    template <class Wire>
    [[nodiscard]] inline auto DgramPump<Wire>::ReadInputs()
        -> Net::awaitable<Result>
    {
        while (!Closed_)
        {
            DatagramPacket Packet;
            const auto Received = co_await Deadline_.AwaitWithCancel(Wire_.Receive(Packet),
                [this]() noexcept { CancelInput(); });
            if (!Received)
            {
                const auto Cause = Received.error();
                if (IsClosingCancellation(Cause))
                {
                    FinishInput();
                    co_return Result{};
                }
                if (Cause.Code == Prism::Fault::Code::Eof || Cause.Code == Prism::Fault::Code::Timeout)
                {
                    Stop(false);
                    co_return Result{};
                }
                Abort(Cause);
                co_return std::unexpected(Cause);
            }
            if (Datagrams_++ == 0U)
                Options_.Observation.FirstTarget(Packet.Target);

            const auto Target = co_await Deadline_.Await(
                Prism::Protocols::ResolveDatagram(Options_.Services, std::move(Packet.Target)));
            if (!Target)
            {
                if (IsClosingCancellation(Target.error()))
                {
                    FinishInput();
                    co_return Result{};
                }
                Abort(Target.error());
                co_return std::unexpected(Target.error());
            }
            if (Target->port() == 0U)
            {
                const Failure Cause{Prism::Fault::Code::InvalidArgument};
                Abort(Cause);
                co_return std::unexpected(Cause);
            }

            auto& Lane = Detail::SelectDatagramFamily(Target->address().is_v4(), V4_, V6_);
            DatagramEgress Value{*Target, std::move(Packet.Payload)};
            boost::system::error_code Error;
            const auto Queued = co_await Deadline_.AwaitIo(
                Lane.Outgoing.async_send(boost::system::error_code{}, std::move(Value),
                    Net::redirect_error(Net::use_awaitable, Error)),
                Error);
            if (!Queued)
            {
                const auto Cause = FirstFailure_.value_or(Queued.error());
                if (IsClosingCancellation(Cause))
                {
                    FinishInput();
                    co_return Result{};
                }
                if (!Closed_)
                    Abort(Cause);
                co_return std::unexpected(Cause);
            }
        }
        FinishInput();
        const auto Cause = FirstFailure_.value_or(Failure{Prism::Fault::Code::Canceled});
        if (FirstFailure_)
            co_return std::unexpected(Cause);
        co_return Result{};
    }

    template <class Wire>
    [[nodiscard]] inline auto DgramPump<Wire>::ReceiveReplies(DatagramFamilyLane& Lane)
        -> Net::awaitable<Result>
    {
        std::array<std::uint8_t, MaxDatagram> Buffer{};
        while (!Closed_)
        {
            if (!Lane.Socket.is_open())
            {
                if (Lane.SenderFinished)
                    co_return Result{};
                boost::system::error_code ReadyError;
                co_await Lane.Ready.async_receive(Net::redirect_error(Net::use_awaitable, ReadyError));
                if (ReadyError)
                {
                    if (Closed_ || Lane.SenderFinished)
                        co_return Result{};
                    const auto Cause = Prism::Fault::FromNative(static_cast<std::error_code>(ReadyError));
                    Abort(Cause);
                    co_return std::unexpected(Cause);
                }
                continue;
            }

            Udp::endpoint Source;
            boost::system::error_code Error;
            std::size_t Count = 0;
            if (Options_.Services.IdleTimeout.count() > 0)
            {
                using Net::experimental::awaitable_operators::operator||;
                auto Receive = Lane.Socket.async_receive_from(Net::buffer(Buffer), Source,
                    Net::redirect_error(Net::use_awaitable, Error));
                boost::system::error_code TimerError;
                auto Timeout = Lane.Idle.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
                const auto Outcome = co_await (std::move(Receive) || std::move(Timeout));
                if (Outcome.index() == 1U)
                {
                    if (TimerError == Net::error::operation_aborted)
                        continue;
                    if (TimerError)
                    {
                        const auto Cause =
                            Prism::Fault::FromNative(static_cast<std::error_code>(TimerError));
                        Abort(Cause);
                        co_return std::unexpected(Cause);
                    }
                    if (Lane.SenderFinished)
                        co_return Result{};
                    continue;
                }
                Count = std::get<0>(std::move(Outcome));
            }
            else
            {
                Count = co_await Lane.Socket.async_receive_from(Net::buffer(Buffer), Source,
                    Net::redirect_error(Net::use_awaitable, Error));
            }
            if (Error)
            {
                if (Closed_ || Error == Net::error::operation_aborted)
                    co_return Result{};
                const auto Cause = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                Abort(Cause);
                co_return std::unexpected(Cause);
            }
            if (!ContainsPeer(Lane, Source))
                continue;
            if (Lane.SenderFinished && Options_.Services.IdleTimeout.count() > 0)
                Lane.Idle.expires_after(Options_.Services.IdleTimeout);

            DatagramReply Reply{Source,
                std::vector<std::uint8_t>(Buffer.begin(),
                    Buffer.begin() + static_cast<std::ptrdiff_t>(Count))};
            boost::system::error_code QueueError;
            const auto Queued = co_await Deadline_.AwaitIo(
                Replies_.async_send(boost::system::error_code{}, std::move(Reply),
                    Net::redirect_error(Net::use_awaitable, QueueError)),
                QueueError);
            if (!Queued)
            {
                if (Closed_)
                    co_return Result{};
                const auto Cause = Queued.error();
                Abort(Cause);
                co_return std::unexpected(Cause);
            }
        }
        co_return Result{};
    }
} // namespace Prism::Protocols
