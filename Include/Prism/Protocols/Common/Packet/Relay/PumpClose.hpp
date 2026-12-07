/**
 * @file PumpClose.hpp
 * @brief 包转发器关闭与取消的模板实现。
 */
#pragma once

#include <Prism/Protocols/Common/Packet/Relay/Pump.hpp>

namespace Prism::Protocols
{
    template <class Wire>
    inline auto DatagramPump<Wire>::FinishInput() noexcept
        -> void
    {
        if (InputEnded_)
        {
            return;
        }
        InputEnded_ = true;
        V4_.Outgoing.close();
        V6_.Outgoing.close();
    }

    template <class Wire>
    inline auto DatagramPump<Wire>::Abort(const Failure Cause) noexcept
        -> void
    {
        Preserve(Cause);
        Closed_ = true;
        FinishInput();
        ClosePumps();
        const auto Control = Wire_.Cancel();
        if (!Control)
        {
            Preserve(ControlFailure_, Control.error());
        }
    }

    template <class Wire>
    [[nodiscard]] inline auto DatagramPump<Wire>::IsClosingCancellation(const Failure& Cause) const noexcept
        -> bool
    {
        return Closed_ &&
            (Cause.Code == Prism::Fault::Code::Canceled || Cause.Native == std::errc::operation_canceled);
    }

    template <class Wire>
    inline auto DatagramPump<Wire>::ClosePumps() noexcept
        -> void
    {
        FinishInput();
        Replies_.close();
        V4_.Ready.close();
        V6_.Ready.close();
        CloseSocket(V4_.Socket, &ControlFailure_);
        CloseSocket(V6_.Socket, &ControlFailure_);
    }

    template <class Wire>
    inline auto DatagramPump<Wire>::CloseSocket(Udp::socket& Socket, std::optional<Failure>* First) noexcept
        -> void
    {
        if (!Socket.is_open())
        {
            return;
        }
        boost::system::error_code Error;
        Socket.cancel(Error);
        if (Error)
        {
            if (First)
            {
                Preserve(*First, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        Error.clear();
        Socket.close(Error);
        if (Error)
        {
            if (First)
            {
                Preserve(*First, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
    }
} // namespace Prism::Protocols
