/**
 * @file Writer.hpp
 * @brief 多路复用会话的唯一 writer 和写入预算职责。
 * @details producer 只入队并等待完成通知；writer 在会话执行器上串行处理
 *          partial write，确保帧边界和 producer 顺序。
 */

#pragma once

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <memory>
#include <utility>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Mux/Session/Contract.hpp>
#include <Prism/Protocols/Mux/Session/WriteLoop.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace Prism::Mux
{

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::EnsureTlsPlane() noexcept -> void
    {
        if (TlsTakeoverTried_ || !Raw_ || TlsTakeover_.Plane())
        {
            return;
        }
        TlsTakeoverTried_ = true;
        // 接管判定内部校验 executor 一致、链透明、握手完成与 I/O 空闲；
        // 任一不满足保持空租约，读写继续走原异步 TLS 机器。
        TlsTakeover_ = Prism::Transport::Detail::TryTakeoverTlsDataPlane(*Raw_);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ReadFrameBytes(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        EnsureTlsPlane();
        auto* Plane = TlsTakeover_.Plane();
        if (!Plane)
        {
            co_return co_await Raw_->ReadExact(Buffer);
        }
        // 批量溢出缓冲先行：飞机调用按帧头/载荷精确循环会把每条 TLS record 的
        // 交付拆成 2 次 plane 往返；溢出缓冲把多帧明文留在会话内按序消费，
        // plane 调用次数随帧密度摊薄。终态在缓冲吃尽后透传，帧边界语义不变。
        std::size_t Total = 0;
        while (Total < Buffer.size())
        {
            if (RxCarryOffset_ < RxCarry_.size())
            {
                const auto Count = (std::min)(Buffer.size() - Total, RxCarry_.size() - RxCarryOffset_);
                std::memcpy(Buffer.data() + Total, RxCarry_.data() + RxCarryOffset_, Count);
                RxCarryOffset_ += Count;
                Total += Count;
                if (RxCarryOffset_ == RxCarry_.size())
                {
                    RxCarry_.clear();
                    RxCarryOffset_ = 0;
                }
                continue;
            }
            if (RxCarryTerminal_.Failed())
            {
                co_return Prism::IoResult{Total, RxCarryTerminal_};
            }
            if (RxCarry_.capacity() < 64U * 1024U)
            {
                RxCarry_.reserve(64U * 1024U);
            }
            RxCarry_.resize(64U * 1024U);
            const auto Part = co_await Plane->ReadSome(std::span<std::byte>(RxCarry_.data(), RxCarry_.size()));
            RxCarry_.resize(Part.Bytes);
            RxCarryOffset_ = 0;
            if (Part.Failure.Failed())
            {
                RxCarryTerminal_ = Part.Failure;
                if (Part.Bytes == 0)
                {
                    co_return Prism::IoResult{Total, Part.Failure};
                }
                continue;
            }
            if (Part.Bytes == 0)
            {
                co_return Prism::IoResult{Total, {Prism::Fault::Code::WouldBlock}};
            }
        }
        co_return Prism::IoResult{Total, {}};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::WriteFrameSteady(std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<Detail::FrameWriteResult>
    {
        EnsureTlsPlane();
        auto* Plane = TlsTakeover_.Plane();
        if (!Plane)
        {
            co_return co_await Detail::WriteFrame(Raw_, Buffer);
        }
        std::size_t Offset = 0;
        const auto Bytes = Prism::AsBytes(Buffer);
        while (Offset < Bytes.size())
        {
            const auto Part = co_await Plane->WriteSome(Bytes.subspan(Offset));
            if (Part.Failure.Failed())
            {
                co_return Detail::FrameWriteResult{make_error_code(Error::IoError), Part.Failure};
            }
            if (Part.Bytes == 0 || Part.Bytes > Bytes.size() - Offset)
            {
                co_return Detail::FrameWriteResult{
                    make_error_code(Error::BrokenPipe),
                    Prism::Fault::Failure{Prism::Fault::Code::IoError}};
            }
            Offset += Part.Bytes;
        }
        co_return Detail::FrameWriteResult{};
    }
    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::EnqueueWrite(
        std::vector<std::uint8_t> Frame,
        ProtocolEc &ErrorCode) -> std::shared_ptr<WriteRequest>
    {
        if (SessionClosed_ || !Raw_ || !Raw_->IsOpen())
        {
            ErrorCode = make_error_code(Error::BrokenPipe);
            return {};
        }
        if (Opt_.MaxPendingWriteBytes != 0)
        {
            const auto Used = (std::min)(PendingWriteBytes_, Opt_.MaxPendingWriteBytes);
            if (Frame.size() > Opt_.MaxPendingWriteBytes - Used)
            {
                ErrorCode = make_error_code(Error::BadLength);
                return {};
            }
        }
        auto Request = std::make_shared<WriteRequest>(Ex_, std::move(Frame));
        PendingWrites_.push_back(Request);
        if (Opt_.MaxPendingWriteBytes != 0)
        {
            PendingWriteBytes_ += Request->Frame.size();
        }
        StartWriter();
        ErrorCode.clear();
        return Request;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RawWrite(std::vector<std::uint8_t> Frame)
        -> Net::awaitable<ProtocolEc>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        ProtocolEc ErrorCode;
        auto Request = EnqueueWrite(std::move(Frame), ErrorCode);
        if (!Request)
        {
            co_return ErrorCode;
        }
        try
        {
            // 取消只中断 producer 的 completion wait；in-flight Request 仍由 writer 持有到真实写入完成。
            co_return co_await Request->Completion.async_receive(Net::use_awaitable);
        }
        catch (...)
        {
            Request->Canceled = true;
            throw;
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    template <std::size_t Size>
    inline auto Session<C, Memory>::RawWrite(std::array<std::uint8_t, Size> Frame)
        -> Net::awaitable<ProtocolEc>
    {
        co_return co_await RawWrite(std::vector<std::uint8_t>(Frame.begin(), Frame.end()));
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::StartWriter() -> void
    {
        if (WriterRunning_ || SessionClosed_)
        {
            return;
        }
        WriterRunning_ = true;
        auto Self = this->shared_from_this();
        Prism::Lifecycle::TaskRequest Request;
        Request.Context = Prism::Lifecycle::FromParent(Identity_);
        Request.StartOnSubmit = true;
        const auto WeakSelf = std::weak_ptr<Session>(Self);
        Request.Cancel = [WeakSelf]
        { if (const auto Owner = WeakSelf.lock()) Owner->CancelRaw(); };
        if (!Tasks_->SpawnTracked(std::move(Request), RunWriter(Self)))
        { WriterRunning_ = false; FailPendingWrites(make_error_code(Error::Canceled)); }

    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CompleteWriteRequest(
        const std::shared_ptr<WriteRequest> &Request,
        const ProtocolEc &ErrorCode) -> void
    {
        if (!Request || Request->CompletionSent)
        {
            return;
        }
        Request->CompletionSent = true;
        ReleasePendingWriteBudget(Request);
        (void)Request->Completion.try_send(boost::system::error_code{}, ErrorCode);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::FailPendingWrites(const ProtocolEc &ErrorCode) -> void
    {
        while (!PendingWrites_.empty())
        {
            auto Request = std::move(PendingWrites_.front());
            PendingWrites_.pop_front();
            if (Request)
            {
                Request->Canceled = true;
                CompleteWriteRequest(Request, ErrorCode);
            }
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::WriteLoop() -> Net::awaitable<void>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        std::shared_ptr<WriteRequest> Request;
        try
        {
            while (!PendingWrites_.empty())
            {
                Request = std::move(PendingWrites_.front());
                PendingWrites_.pop_front();
                if (!Request)
                {
                    continue;
                }
                if (Request->Canceled)
                {
                    CompleteWriteRequest(Request, make_error_code(Error::Canceled));
                    Request.reset();
                    continue;
                }

                auto WriteResult = Detail::FrameWriteResult{
                    make_error_code(Error::BrokenPipe),
                    Prism::Fault::Failure{Prism::Fault::Code::IoError}};
                if (!SessionClosed_ && Raw_ && Raw_->IsOpen())
                {
                    WriteResult = co_await WriteFrameSteady(Request->Frame);
                }
                if (WriteResult.ErrorCode)
                {
                    Teardown(WriteResult.Terminal, WriteResult.ErrorCode);
                    if (Raw_)
                    {
                        (void)Raw_->Close();
                    }
                    CompleteWriteRequest(Request, WriteResult.ErrorCode);
                    Request.reset();
                    break;
                }
                CompleteWriteRequest(Request, WriteResult.ErrorCode);
                Request.reset();
            }
        }
        catch (...)
        {
            const auto ErrorCode = make_error_code(Error::IoError);
            Teardown(Prism::Fault::Failure{Prism::Fault::Code::IoError}, ErrorCode);
            if (Raw_)
            {
                (void)Raw_->Close();
            }
            CompleteWriteRequest(Request, ErrorCode);
            Request.reset();
        }
        WriterRunning_ = false;
        co_return;
    }

} // namespace Prism::Mux
