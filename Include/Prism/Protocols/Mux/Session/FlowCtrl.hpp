/**
 * @file FlowCtrl.hpp
 * @brief 多路复用会话的 flow control 和接收预算职责。
 */

#pragma once

#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <limits>
#include <memory>

#include <Prism/Protocols/Mux/Session/Session.hpp>
#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Mux
{

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline constexpr auto Session<C, Memory>::UsesFlowControl() noexcept
        -> bool
    {
        if constexpr (requires { C::UsesFlowControl; })
        {
            return C::UsesFlowControl;
        }
        return false;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline constexpr auto Session<C, Memory>::InitialFlowWindow() noexcept
        -> std::uint64_t
    {
        if constexpr (requires { C::InitialWindow; })
        {
            return C::InitialWindow;
        }
        return 0;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::InitializeLocalFlow(const std::uint32_t StreamId)
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            Flow_[StreamId] = FlowState{
                .SendWindow = InitialFlowWindow(),
                .ReceiveWindow = InitialFlowWindow(),
                .Notify = std::make_shared<FlowNotify>(Ex_, 1)};
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::InitializeIncomingFlow(const FrameType &Frame)
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            auto SendWindow = InitialFlowWindow();
            if constexpr (requires(const FrameType &Value)
                          {
                              C::OpenSendWindow(Value);
                          })
            {
                SendWindow = C::OpenSendWindow(Frame);
            }
            Flow_[C::FrameStreamId(Frame)] = FlowState{
                .SendWindow = SendWindow,
                .ReceiveWindow = InitialFlowWindow(),
                .Notify = std::make_shared<FlowNotify>(Ex_, 1)};
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RemoveFlow(const std::uint32_t StreamId)
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            if (const auto It = Flow_.find(StreamId); It != Flow_.end())
            {
                if (It->second.Notify)
                {
                    (void)It->second.Notify->try_send(boost::system::error_code{});
                }
                Flow_.erase(It);
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::WakeFlowWaiters() noexcept
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            for (auto& [Id, State] : Flow_)
            {
                (void)Id;
                if (State.Notify)
                {
                    try
                    {
                        (void)State.Notify->try_send(boost::system::error_code{});
                    }
                    catch (...)
                    {
                        CloseFailure_.Record(CloseException(std::current_exception()));
                        Tasks_->Block();
                    }
                }
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::AddSendWindow(
        const std::uint32_t StreamId,
        const std::uint32_t Delta)
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            const auto It = Flow_.find(StreamId);
            if (It == Flow_.end())
            {
                return;
            }
            const auto Limit = (std::numeric_limits<std::uint64_t>::max)();
            if (Delta > Limit - It->second.SendWindow)
            {
                It->second.SendWindow = Limit;
            }
            else
            {
                It->second.SendWindow += Delta;
            }
            if (It->second.Notify)
            {
                (void)It->second.Notify->try_send(boost::system::error_code{});
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ReturnSendWindow(
        const std::uint32_t StreamId,
        const std::size_t Delta)
        -> void
    {
        const auto Bounded = (std::min)(
            Delta, static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()));
        AddSendWindow(StreamId, static_cast<std::uint32_t>(Bounded));
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::ReserveSendWindow(
        const std::uint32_t StreamId,
        const std::size_t Requested)
        -> std::size_t
    {
        if constexpr (UsesFlowControl())
        {
            const auto It = Flow_.find(StreamId);
            if (It == Flow_.end())
            {
                return 0;
            }
            const auto Granted = (std::min)(
                Requested, static_cast<std::size_t>(It->second.SendWindow));
            It->second.SendWindow -= Granted;
            return Granted;
        }
        return Requested;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::WaitForSendWindow(
        const std::uint32_t StreamId)
        -> Net::awaitable<bool>
    {
        if constexpr (UsesFlowControl())
        {
            while (!SessionClosed_)
            {
                const auto It = Flow_.find(StreamId);
                if (It == Flow_.end() || !It->second.Notify)
                {
                    co_return false;
                }
                if (It->second.SendWindow != 0)
                {
                    co_return true;
                }
                auto Notify = It->second.Notify;
                Notify->reset();
                co_await Notify->async_receive(Net::use_awaitable);
            }
            co_return false;
        }
        co_return true;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::IncreaseReceiveWindow(
        const std::uint32_t StreamId,
        const std::uint32_t Delta)
        -> void
    {
        if constexpr (UsesFlowControl())
        {
            const auto It = Flow_.find(StreamId);
            if (It == Flow_.end())
            {
                return;
            }
            const auto Limit = (std::numeric_limits<std::uint64_t>::max)();
            if (Delta > Limit - It->second.ReceiveWindow)
            {
                It->second.ReceiveWindow = Limit;
            }
            else
            {
                It->second.ReceiveWindow += Delta;
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::OnStreamRxConsumed(
        const std::uint32_t StreamId,
        const std::size_t Bytes) noexcept
        -> void
    {
        SessionRxBytes_ -= std::min(SessionRxBytes_, Bytes);
        if constexpr (requires(std::uint32_t Id, std::uint32_t Delta)
                      {
                          C::BuildWindowUpdate(Id, Delta);
                      })
        {
            if (Bytes == 0 || SessionClosed_ || !Raw_ || !Raw_->IsOpen())
            {
                return;
            }
            if constexpr (UsesFlowControl())
            {
                if (!Flow_.contains(StreamId))
                {
                    return;
                }
            }
            try
            {
                std::uint64_t Batch = 1U;
                if constexpr (requires { C::ReceiveCreditBatch; })
                {
                    Batch = C::ReceiveCreditBatch;
                }
                Batch = (std::max)(Batch, std::uint64_t{1U});

                if constexpr (UsesFlowControl())
                {
                    auto& State = Flow_.at(StreamId);
                    const auto Limit = (std::numeric_limits<std::uint64_t>::max)();
                    if (Bytes > Limit - State.PendingReceiveCredit)
                    {
                        State.PendingReceiveCredit = Limit;
                    }
                    else
                    {
                        State.PendingReceiveCredit =
                            State.PendingReceiveCredit + static_cast<std::uint64_t>(Bytes);
                    }
                    while (State.PendingReceiveCredit >= Batch)
                    {
                        const auto Delta = static_cast<std::uint32_t>((std::min)(State.PendingReceiveCredit,
                            static_cast<std::uint64_t>((std::numeric_limits<std::uint32_t>::max)())));
                        ProtocolEc ErrorCode;
                        const auto Request = EnqueueWrite(C::BuildWindowUpdate(StreamId, Delta), ErrorCode);
                        if (!Request)
                            return;
                        State.PendingReceiveCredit -= Delta;
                        IncreaseReceiveWindow(StreamId, Delta);
                    }
                }
                else
                {
                    const auto Delta = static_cast<std::uint32_t>((std::min)(Bytes,
                        static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)())));
                    if (Delta == 0)
                        return;
                    ProtocolEc ErrorCode;
                    if (!EnqueueWrite(C::BuildWindowUpdate(StreamId, Delta), ErrorCode))
                        return;
                }
            }
            catch (...)
            {
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::DeliverRx(
        const std::shared_ptr<StreamHdl<Memory>> &Handle,
        const std::span<const std::uint8_t> Payload)
        -> bool
    {
        if (Payload.empty())
        {
            return true;
        }
        if (!Handle || Handle->IsClosed())
        {
            return true;
        }
        const auto Used = (std::min)(SessionRxBytes_, Opt_.MaxSessionRxBytes);
        if (Opt_.MaxSessionRxBytes != 0 &&
            Payload.size() > Opt_.MaxSessionRxBytes - Used)
        {
            (void)Diagnose::Warn(Opt_.Trace,
                "MuxReceiveRejected Reason=SessionBudget Bytes={} Queued={} Limit={}",
                Payload.size(), SessionRxBytes_, Opt_.MaxSessionRxBytes);
            return false;
        }
        if constexpr (UsesFlowControl())
        {
            const auto It = Flow_.find(Handle->Id());
            if (It == Flow_.end())
            {
                (void)Diagnose::Warn(Opt_.Trace, "MuxReceiveRejected Reason=UnknownFlow");
                return false;
            }
            if (Payload.size() > It->second.ReceiveWindow)
            {
                (void)Diagnose::Warn(Opt_.Trace,
                    "MuxReceiveRejected Reason=FlowWindow Bytes={} Available={}",
                    Payload.size(), It->second.ReceiveWindow);
                return false;
            }
            It->second.ReceiveWindow -= Payload.size();
        }
        if (!Handle->PushRx(Payload))
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxReceiveRejected Reason=StreamRejected");
            return false;
        }
        SessionRxBytes_ += Payload.size();
        return true;
    }

    /**
     * @brief 以所有权移交交付数据帧；预算与窗口校验语义与 DeliverRx 完全一致，
     *         唯一区别是 payload vector 直接入流队列，消除逐帧全量拷贝。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::DeliverRxOwned(
        const std::shared_ptr<StreamHdl<Memory>> &Handle,
        std::vector<std::uint8_t> &&Payload)
        -> bool
    {
        if (Payload.empty())
        {
            return true;
        }
        if (!Handle || Handle->IsClosed())
        {
            return true;
        }
        const auto Used = (std::min)(SessionRxBytes_, Opt_.MaxSessionRxBytes);
        if (Opt_.MaxSessionRxBytes != 0 &&
            Payload.size() > Opt_.MaxSessionRxBytes - Used)
        {
            (void)Diagnose::Warn(Opt_.Trace,
                "MuxReceiveRejected Reason=SessionBudget Bytes={} Queued={} Limit={}",
                Payload.size(), SessionRxBytes_, Opt_.MaxSessionRxBytes);
            return false;
        }
        if constexpr (UsesFlowControl())
        {
            const auto It = Flow_.find(Handle->Id());
            if (It == Flow_.end())
            {
                (void)Diagnose::Warn(Opt_.Trace, "MuxReceiveRejected Reason=UnknownFlow");
                return false;
            }
            if (Payload.size() > It->second.ReceiveWindow)
            {
                (void)Diagnose::Warn(Opt_.Trace,
                    "MuxReceiveRejected Reason=FlowWindow Bytes={} Available={}",
                    Payload.size(), It->second.ReceiveWindow);
                return false;
            }
            It->second.ReceiveWindow -= Payload.size();
        }
        const auto PayloadBytes = Payload.size();
        if (!Handle->PushRxOwned(std::move(Payload)))
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxReceiveRejected Reason=StreamRejected");
            return false;
        }
        SessionRxBytes_ += PayloadBytes;
        return true;
    }

} // namespace Prism::Mux
