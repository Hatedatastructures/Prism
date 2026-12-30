/**
 * @file Writer.hpp
 * @brief 多路复用会话的唯一 writer 和写入预算职责。
 * @details 写入在会话执行器上串行推进。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Mux::Detail
{

    /** @brief 一个帧写入的协议结果与原始传输终态。 */
    struct FrameWriteResult final
    {
        /** @brief 会话使用的协议错误码。 */
        ProtocolEc ErrorCode{};
        /** @brief 底层传输终态或本地构造的失败。 */
        Prism::Fault::Failure Terminal{};
    };

} // namespace Prism::Mux::Detail

namespace Prism::Mux
{

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::ReadFrameBytes(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        auto* Plane = Plane_.get();
        if (!Plane)
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        std::size_t Total = 0;
        while (Total < Buffer.size())
        {
            Prism::IoResult Part;
            if (const auto Sync = Plane->TryReadSomeSync(Buffer.subspan(Total)))
            {
                Part = *Sync;
            }
            else
            {
                Part = co_await Plane->ReadSome(Buffer.subspan(Total));
            }
            if (Part.Bytes > Buffer.size() - Total)
                co_return Prism::IoResult{Total, {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
            Total += Part.Bytes;
            if (Part.Failure.Failed())
                co_return Prism::IoResult{Total, Part.Failure};
            if (Part.Bytes == 0)
                co_return Prism::IoResult{Total, {Prism::Fault::Code::WouldBlock}};
        }
        co_return Prism::IoResult{Total, {}};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::WriteFrameSteady(std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<Detail::FrameWriteResult>
    {
        auto* Plane = Plane_.get();
        if (!Plane)
            co_return Detail::FrameWriteResult{make_error_code(Error::Canceled),
                Prism::Fault::Failure{Prism::Fault::Code::Canceled}};
        std::size_t Offset = 0;
        const auto Bytes = Prism::AsBytes(Buffer);
        while (Offset < Bytes.size())
        {
            Prism::IoResult Part;
            if (const auto Sync = Plane->TryWriteSomeSync(Bytes.subspan(Offset)))
            {
                Part = *Sync;
            }
            else
            {
                Part = co_await Plane->WriteSome(Bytes.subspan(Offset));
            }
            if (Part.Failure.Failed())
            {
                co_return Detail::FrameWriteResult{make_error_code(Error::IoError), Part.Failure};
            }
            if (Part.Bytes == 0 || Part.Bytes > Bytes.size() - Offset)
            {
                co_return Detail::FrameWriteResult{make_error_code(Error::BrokenPipe),
                    Prism::Fault::Failure{Prism::Fault::Code::IoError}};
            }
            Offset += Part.Bytes;
        }
        co_return Detail::FrameWriteResult{};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::EnqueueWrite(std::vector<std::uint8_t> Frame, ProtocolEc& ErrorCode,
        const Detail::WriteOptions Options)
        -> std::shared_ptr<WriteRequest>
    {
        if (SessionClosed_ || !Raw_ || !Raw_->IsOpen())
        {
            ErrorCode = make_error_code(Error::BrokenPipe);
            return {};
        }
        if (Opt_.MaxPendingWriteBytes != 0)
        {
            constexpr std::size_t ControlFrameBudgetSlack{4096U};
            auto Limit = Opt_.MaxPendingWriteBytes;
            if (Options.AllowControlSlack)
            {
                if (Limit <= (std::numeric_limits<std::size_t>::max)() - ControlFrameBudgetSlack)
                {
                    Limit += ControlFrameBudgetSlack;
                }
                else
                {
                    Limit = (std::numeric_limits<std::size_t>::max)();
                }
            }
            const auto Used = (std::min)(PendingWriteBytes_, Limit);
            if (Frame.size() > Limit - Used)
            {
                Pools_.RecycleTx(std::move(Frame));
                ErrorCode = make_error_code(Error::BadLength);
                return {};
            }
        }
        std::shared_ptr<WriteRequest> Request;
        if (!FreeWriteRequests_.empty())
        {
            Request = std::move(FreeWriteRequests_.back());
            FreeWriteRequests_.pop_back();
            Request->Frame = std::move(Frame);
            Request->Canceled = false;
            Request->BudgetReleased = false;
            Request->CompletionSent = false;
            Request->HasWaiter = Options.HasWaiter;
            Request->Completion.reset();
        }
        else
        {
            Request = std::make_shared<WriteRequest>(Ex_, std::move(Frame));
            Request->HasWaiter = Options.HasWaiter;
        }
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
    inline auto Session<C, Memory>::RawWrite(std::vector<std::uint8_t> Frame, const bool AllowControlSlack)
        -> Net::awaitable<ProtocolEc>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        ProtocolEc ErrorCode;
        auto Request = EnqueueWrite(std::move(Frame), ErrorCode,
            Detail::WriteOptions{.AllowControlSlack = AllowControlSlack, .HasWaiter = true});
        if (!Request)
        {
            co_return ErrorCode;
        }
        try
        {
            // 取消只中断 producer 的 completion wait；in-flight Request 仍由 writer 持有到真实写入完成。
            const auto Result = co_await Request->Completion.async_receive(Net::use_awaitable);
            if (!SessionClosed_ && !Request->Canceled && Request.use_count() == 1 &&
                Prism::Executor::RunningInThisThread(Ex_) &&
                FreeWriteRequests_.size() < Detail::FrameBufferPool::MaxEntries)
            {
                Request->Frame.clear();
                Request->BudgetReleased = false;
                Request->CompletionSent = false;
                Request->HasWaiter = false;
                Request->Completion.reset();
                FreeWriteRequests_.push_back(std::move(Request));
            }
            co_return Result;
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
        if (SessionClosed_ || !PlaneReady_)
        {
            return;
        }
        if (WriterRunning_)
        {
            (void)WriterWake_.try_send(boost::system::error_code{});
            return;
        }
        WriterRunning_ = true;
        auto Self = this->shared_from_this();
        Prism::Lifecycle::TaskRequest Request;
        Request.Context = Prism::Lifecycle::FromParent(Identity_);
        Request.StartOnSubmit = true;
        const auto WeakSelf = std::weak_ptr<Session>(Self);
        Request.Cancel = [WeakSelf]
        {
            if (const auto Owner = WeakSelf.lock())
                Owner->CancelRaw();
        };
        if (!Tasks_->SpawnTracked(std::move(Request), RunWriter(Self)))
        {
            WriterRunning_ = false;
            FailPendingWrites(make_error_code(Error::Canceled));
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::CompleteWriteRequest(const std::shared_ptr<WriteRequest>& Request,
        const ProtocolEc& ErrorCode) -> void
    {
        if (!Request || Request->CompletionSent)
        {
            return;
        }
        Request->CompletionSent = true;
        ReleasePendingWriteBudget(Request);
        if (Request->HasWaiter)
        {
            (void)Request->Completion.try_send(boost::system::error_code{}, ErrorCode);
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::FailPendingWrites(const ProtocolEc& ErrorCode) -> void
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
            while (!SessionClosed_)
            {
                if (PendingWrites_.empty())
                {
                    boost::system::error_code WakeError;
                    co_await WriterWake_.async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
                    if (WakeError || SessionClosed_)
                    {
                        break;
                    }
                    continue;
                }
                Request = std::move(PendingWrites_.front());
                PendingWrites_.pop_front();
                if (!Request)
                {
                    continue;
                }
                if (Request->Canceled)
                {
                    CompleteWriteRequest(Request, make_error_code(Error::Canceled));
                    Pools_.RecycleTx(std::move(Request->Frame));
                    Request.reset();
                    continue;
                }

                auto WriteResult = Detail::FrameWriteResult{make_error_code(Error::BrokenPipe),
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
                if (!SessionClosed_)
                {
                    Pools_.RecycleTx(std::move(Request->Frame));
                }
                if (!SessionClosed_ && !Request->Canceled && Request.use_count() == 1 &&
                    FreeWriteRequests_.size() < Detail::FrameBufferPool::MaxEntries)
                {
                    Request->Frame.clear();
                    Request->BudgetReleased = false;
                    Request->CompletionSent = false;
                    Request->HasWaiter = false;
                    Request->Completion.reset();
                    FreeWriteRequests_.push_back(std::move(Request));
                }
                else
                {
                    Request.reset();
                }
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
