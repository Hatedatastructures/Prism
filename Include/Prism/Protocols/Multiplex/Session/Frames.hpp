/**
 * @file Frames.hpp
 * @brief 多路复用会话的帧读取、解析、分发和流 ID 职责。
 * @details 读取或校验失败会拆除会话。
 */

#pragma once

#include <Prism/Protocols/Multiplex/Framing.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>
#include <Prism/Protocols/Multiplex/Types.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Mux
{

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::FrameLoop() -> Net::awaitable<void>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        std::vector<std::uint8_t> Header(C::HeaderLen);
        std::vector<std::uint8_t> Payload;

        while (Raw_ && Raw_->IsOpen() && !SessionClosed_)
        {
            // 读帧头。
            const auto HeaderRead = co_await ReadFrameBytes(
                std::as_writable_bytes(std::span<std::uint8_t>(Header.data(), C::HeaderLen)));
            if (HeaderRead.Bytes != C::HeaderLen)
            {
                auto Level = Diagnose::LogLevel::Warn;
                if (HeaderRead.Bytes == 0U &&
                    (HeaderRead.Failure.Code == Prism::Fault::Code::Eof ||
                        HeaderRead.Failure.Code == Prism::Fault::Code::Canceled))
                {
                    Level = Diagnose::LogLevel::Debug;
                }
                (void)Diagnose::Detail::SubmitFormatted(
                    Diagnose::Detail::SubmitRequest{Level, &Opt_.Trace, {}, Diagnose::SubmissionKind::Ordinary},
                    "MuxFrameHeaderReadTerminal Session={} Bytes={} Expected={} FaultCode={} Native={}/{}",
                    Identity_.SessionId.Value(), HeaderRead.Bytes, C::HeaderLen,
                    Prism::Fault::Describe(HeaderRead.Failure.Code),
                    HeaderRead.Failure.Native.category().name(), HeaderRead.Failure.Native.value());
                Teardown(HeaderRead.Failure);
                if (Raw_)
                {
                    (void)Raw_->Close();
                }
                co_return;
            }

            // 解析帧头。
            FrameType Frame{};
            const auto ParseError = C::ParseHeader(Header, Frame);
            if (ParseError != Error::None)
            {
                (void)Diagnose::Warn(Opt_.Trace,
                    "MuxFrameHeaderParseFailed Session={} WireError={} Action=CloseSession",
                    Identity_.SessionId.Value(), static_cast<int>(ParseError));
                ProtocolErrorTeardown();
                co_return;
            }

            // 读负载。
            const auto Len = C::PayloadLen(Frame);
            if (Len == 0)
            {
                if (C::ParsePayload(Frame, {}) != Error::None)
                {
                    (void)Diagnose::Warn(Opt_.Trace, "MuxEmptyPayloadParseFailed Action=CloseSession");
                    ProtocolErrorTeardown();
                    co_return;
                }
                Dispatch(Frame, {});
                if (HeaderRead.Failure.Failed())
                {
                    Teardown(HeaderRead.Failure);
                    if (Raw_)
                    {
                        (void)Raw_->Close();
                    }
                    co_return;
                }
                continue;
            }
            if (Len > C::MaxPayloadLen)
            {
                (void)Diagnose::Warn(Opt_.Trace, "MuxFramePayloadLimitExceeded Action=CloseSession");
                ProtocolErrorTeardown();
                co_return;
            }
            if (HeaderRead.Failure.Failed())
            {
                Teardown(HeaderRead.Failure);
                if (Raw_)
                {
                    (void)Raw_->Close();
                }
                co_return;
            }
            Payload.resize(Len);
            const auto PayloadRead =
                co_await ReadFrameBytes(std::as_writable_bytes(std::span<std::uint8_t>(Payload.data(), Len)));
            if (PayloadRead.Bytes != Len)
            {
                Teardown(PayloadRead.Failure);
                if (Raw_)
                {
                    (void)Raw_->Close();
                }
                co_return;
            }
            if (C::ParsePayload(Frame, Payload) != Error::None)
            {
                (void)Diagnose::Warn(Opt_.Trace, "MuxFramePayloadParseFailed Action=CloseSession");
                ProtocolErrorTeardown();
                co_return;
            }
            DispatchOwned(Frame, std::move(Payload));
            if (PayloadRead.Failure.Failed())
            {
                Teardown(PayloadRead.Failure);
                if (Raw_)
                {
                    (void)Raw_->Close();
                }
                co_return;
            }
        }
        Teardown();
        co_return;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::FailControl(const Prism::Fault::Failure Failure,
        const ProtocolEc& ErrorCode) -> void
    {
        Teardown(Failure, ErrorCode);
        if (Raw_)
        {
            (void)Raw_->Close();
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::HandleControl(const FrameType& Frame) -> bool
    {
        try
        {
            auto Action = C::Control(Frame);
            switch (Action.Kind)
            {
            case ControlKind::Stream:
                return false;
            case ControlKind::Ignore:
                return true;
            case ControlKind::StopOpening:
                PeerGoaway_ = true;
                return true;
            case ControlKind::ProtocolError:
                ProtocolErrorTeardown();
                return true;
            case ControlKind::RemoteError:
                FailControl({Prism::Fault::Code::ConnectionAborted}, make_error_code(Error::IoError));
                return true;
            case ControlKind::Reply: {
                ProtocolEc ErrorCode;
                const auto Request = EnqueueWrite(std::move(Action.Response), ErrorCode);
                if (!Request || Request->Canceled)
                {
                    auto Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                    if (ErrorCode == make_error_code(Error::BadLength))
                    {
                        Failure = {Prism::Fault::Code::ResourceUnavailable};
                    }
                    else if (Request && Request->Canceled)
                    {
                        Failure = {Prism::Fault::Code::Blocked};
                        ErrorCode = make_error_code(Error::Canceled);
                    }
                    FailControl(Failure, ErrorCode);
                }
                return true;
            }
            }
        }
        catch (const std::bad_alloc&)
        {
            FailControl({Prism::Fault::Code::ResourceUnavailable}, make_error_code(Error::IoError));
            return true;
        }
        catch (...)
        {
            FailControl({Prism::Fault::Code::IoError}, make_error_code(Error::IoError));
            return true;
        }
        ProtocolErrorTeardown();
        return true;
    }

    /** @brief DATA/FIN 帧以所有权移交交付 payload，消除逐帧全量拷贝；
     *         窗口控制/会话级帧 payload 语义不变（小而罕见，走原拷贝路径）。 */
    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::DispatchOwned(const FrameType& Frame, std::vector<std::uint8_t>&& Payload)
        -> void
    {
        if constexpr (requires(const FrameType& Value) {
                          C::IsWindowUpdate(Value);
                          C::IsWindowAck(Value);
                          C::IsOpenFrame(Value);
                          C::WindowDelta(Value);
                      })
        {
            const auto IsWindowControl =
                C::IsWindowUpdate(Frame) && (C::IsWindowAck(Frame) || !C::IsOpenFrame(Frame));
            if (IsWindowControl)
            {
                AddSendWindow(C::FrameStreamId(Frame), C::WindowDelta(Frame));
                if constexpr (requires(const FrameType& Value) { C::IsWindowTerminal(Value); })
                {
                    if (!C::IsWindowTerminal(Frame))
                        return;
                }
                else
                    return;
            }
        }
        if (HandleControl(Frame))
        {
            return;
        }
        const auto Event = C::FrameEvent(Frame);
        switch (Event)
        {
        case StreamEvent::Open:
            DispatchOpen(Frame, Payload);
            break;
        case StreamEvent::Data: {
            const auto Id = C::FrameStreamId(Frame);
            const auto It = Streams_.find(Id);
            if (It != Streams_.end() && It->second)
            {
                if (!DeliverRxOwned(It->second, std::move(Payload)))
                {
                    ProtocolErrorTeardown();
                }
                return;
            }
            Dispatch(Frame, Payload);
            break;
        }
        case StreamEvent::Fin: {
            const auto Id = C::FrameStreamId(Frame);
            if (IsRejectedStream(Id))
            {
                ForgetRejectedStream(Id);
                break;
            }
            const auto It = Streams_.find(Id);
            if (It != Streams_.end() && It->second)
            {
                if (It->second->IsPeerEof())
                {
                    ProtocolErrorTeardown();
                    break;
                }
                if constexpr (requires { C::FinCanCarryPayload; })
                {
                    if constexpr (C::FinCanCarryPayload)
                    {
                        if (!Payload.empty() && !DeliverRxOwned(It->second, std::move(Payload)))
                        {
                            ProtocolErrorTeardown();
                            break;
                        }
                    }
                }
                It->second->SetPeerEof();
            }
            break;
        }
        default:
            Dispatch(Frame, Payload);
            break;
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::IsRejectedStream(
        const std::uint32_t StreamId) const noexcept -> bool
    {
        return std::find(RejectedStreams_.begin(), RejectedStreams_.end(), StreamId) !=
            RejectedStreams_.end();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RejectIncomingStream(const std::uint32_t StreamId) -> void
    {
        if (!IsRejectedStream(StreamId))
        {
            constexpr std::size_t MaxRejectedStreams = 1024;
            if (RejectedStreams_.size() >= MaxRejectedStreams)
            {
                (void)Diagnose::Warn(Opt_.Trace, "MuxRejectedStreamTrackingExhausted Action=CloseSession");
                ProtocolErrorTeardown();
                return;
            }
            try
            {
                RejectedStreams_.push_back(StreamId);
            }
            catch (const std::bad_alloc&)
            {
                ProtocolErrorTeardown();
                return;
            }
        }
        ProtocolEc ErrorCode;
        if (!EnqueueWrite(C::BuildRst(StreamId), ErrorCode))
            ProtocolErrorTeardown();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ForgetRejectedStream(const std::uint32_t StreamId) noexcept -> void
    {
        const auto It = std::find(RejectedStreams_.begin(), RejectedStreams_.end(), StreamId);
        if (It != RejectedStreams_.end())
            RejectedStreams_.erase(It);
    }

    /** @brief 接收 SYN 的唯一 stream 创建与预算 owner；当前 session executor 执行，不产生第二事实。 */
    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::DispatchOpen(const FrameType& Frame,
        std::span<const std::uint8_t> Payload) -> void
    {
        const auto Id = C::FrameStreamId(Frame);
        if (Id == 0 || Streams_.contains(Id))
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxOpenRejected Reason=InvalidOrDuplicateStream");
            ProtocolErrorTeardown();
            return;
        }
        if (IsRejectedStream(Id))
        {
            RejectIncomingStream(Id);
            return;
        }
        if (!IsPeerStreamId(Id))
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxOpenRejected Reason=InvalidStreamId");
            ProtocolErrorTeardown();
            return;
        }
        if (Streams_.size() >= Opt_.MaxStreams)
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxOpenRejected Reason=StreamLimit Active={} Limit={}",
                Streams_.size(), Opt_.MaxStreams);
            if constexpr (requires { C::CanRejectIncomingStream; })
            {
                if constexpr (C::CanRejectIncomingStream)
                {
                    RejectIncomingStream(Id);
                    return;
                }
            }
            ProtocolErrorTeardown();
            return;
        }
        auto Handle = std::make_shared<StreamHandle<Memory>>(
            StreamOptions{Id, Opt_.MaxStreamRxBytes, TaskContextForStream(Id)}, this->shared_from_this());
        Streams_[Id] = Handle;
        InitializeIncomingFlow(Frame);
        if constexpr (requires(const FrameType& Value) {
                          C::IsOpenFrame(Value);
                          C::BuildOpenAck(std::uint32_t{});
                      })
        {
            if (C::IsOpenFrame(Frame))
            {
                ProtocolEc AckError;
                (void)EnqueueWrite(C::BuildOpenAck(Id), AckError);
            }
        }
        Incoming_.push_back(Handle);
        AcceptNotify_.try_send(boost::system::error_code{});
        if (!Payload.empty())
        {
            if (!DeliverRx(Handle, Payload))
            {
                ProtocolErrorTeardown();
            }
        }
        return;
    }

    /** @brief 已有流 DATA 与显式允许的隐式开流，错误仍由同 session teardown 收口。 */
    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::DispatchData(const FrameType& Frame,
        std::span<const std::uint8_t> Payload) -> void
    {
        const auto Id = C::FrameStreamId(Frame);
        const auto It = Streams_.find(Id);
        if (It != Streams_.end() && It->second)
        {
            if (!DeliverRx(It->second, Payload))
            {
                ProtocolErrorTeardown();
            }
            return;
        }
        if (IsRejectedStream(Id))
            return;
        // 隐式开流（h2mux 无 SYN 帧：首数据帧即开流）。
        if (Id == 0)
        {
            return;
        }
        if constexpr (requires { C::AllowsImplicitOpen; })
        {
            if (!C::AllowsImplicitOpen)
            {
                ProtocolErrorTeardown();
                return;
            }
        }
        else
        {
            ProtocolErrorTeardown();
            return;
        }
        if (!IsPeerStreamId(Id))
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxOpenRejected Reason=InvalidStreamId");
            ProtocolErrorTeardown();
            return;
        }
        if (Streams_.size() >= Opt_.MaxStreams)
        {
            (void)Diagnose::Warn(Opt_.Trace, "MuxOpenRejected Reason=StreamLimit Active={} Limit={}",
                Streams_.size(), Opt_.MaxStreams);
            ProtocolErrorTeardown();
            return;
        }
        auto Handle = std::make_shared<StreamHandle<Memory>>(
            StreamOptions{Id, Opt_.MaxStreamRxBytes, TaskContextForStream(Id)}, this->shared_from_this());
        Streams_[Id] = Handle;
        Incoming_.push_back(Handle);
        AcceptNotify_.try_send(boost::system::error_code{});
        if (!Payload.empty())
        {
            if (!DeliverRx(Handle, Payload))
            {
                ProtocolErrorTeardown();
            }
        }
        return;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::Dispatch(const FrameType& Frame,
        const std::span<const std::uint8_t> Payload) -> void
    {
        if constexpr (requires(const FrameType& Value) {
                          C::IsWindowUpdate(Value);
                          C::IsWindowAck(Value);
                          C::IsOpenFrame(Value);
                          C::WindowDelta(Value);
                      })
        {
            const auto IsWindowControl =
                C::IsWindowUpdate(Frame) && (C::IsWindowAck(Frame) || !C::IsOpenFrame(Frame));
            if (IsWindowControl)
            {
                AddSendWindow(C::FrameStreamId(Frame), C::WindowDelta(Frame));
                if constexpr (requires(const FrameType& Value) { C::IsWindowTerminal(Value); })
                {
                    if (!C::IsWindowTerminal(Frame))
                        return;
                }
                else
                    return;
            }
        }

        if (HandleControl(Frame))
        {
            return;
        }
        const auto Event = C::FrameEvent(Frame);
        switch (Event)
        {
        case StreamEvent::Open:
            DispatchOpen(Frame, Payload);
            break;
        case StreamEvent::Data:
            DispatchData(Frame, Payload);
            break;
        case StreamEvent::Fin: {
            const auto Id = C::FrameStreamId(Frame);
            if (IsRejectedStream(Id))
            {
                ForgetRejectedStream(Id);
                break;
            }
            const auto It = Streams_.find(Id);
            if (It != Streams_.end() && It->second)
            {
                if (It->second->IsPeerEof())
                {
                    ProtocolErrorTeardown();
                    break;
                }
                if constexpr (requires { C::FinCanCarryPayload; })
                {
                    if constexpr (C::FinCanCarryPayload)
                    {
                        if (!Payload.empty() && !DeliverRx(It->second, Payload))
                        {
                            ProtocolErrorTeardown();
                            break;
                        }
                    }
                }
                It->second->SetPeerEof();
            }
            break;
        }
        case StreamEvent::Rst: {
            const auto Id = C::FrameStreamId(Frame);
            ForgetRejectedStream(Id);
            RemoveFlow(Id);
            const auto It = Streams_.find(Id);
            if (It != Streams_.end() && It->second)
            {
                It->second->OnRst(); // 唤醒挂起读（返回 0）。
            }
            Streams_.erase(Id);
            break;
        }
        default:
            break; // 会话级/心跳帧：忽略。
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::AllocateId() -> std::uint32_t
    {
        if (Streams_.size() >= Opt_.MaxStreams)
        {
            return 0;
        }
        const bool Odd = Opt_.Role == Prism::Mux::Role::Client;
        constexpr auto MaxId = (std::numeric_limits<std::uint32_t>::max)();
        const auto FirstId = std::uint32_t{1} + static_cast<std::uint32_t>(!Odd);
        const auto ExpectedParity = static_cast<std::uint32_t>(Odd);
        if (NextId_ == 0)
        {
            NextId_ = FirstId;
        }
        else
        {
            // 32 位流 ID 单调递增，耗尽前禁止无符号回绕复用旧 ID。
            if (NextId_ > MaxId - 2U)
            {
                StreamIdExhausted_ = true;
                return 0;
            }
            NextId_ += 2U;
        }
        if (NextId_ == 0 || (NextId_ & 1U) != ExpectedParity || Streams_.contains(NextId_))
        {
            StreamIdExhausted_ = true;
            return 0;
        }
        return NextId_;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::IsPeerStreamId(const std::uint32_t Id) const noexcept
        -> bool
    {
        const bool PeerOdd = Opt_.Role == Prism::Mux::Role::Server;
        return ((Id & 1U) != 0U) == PeerOdd;
    }

} // namespace Prism::Mux
