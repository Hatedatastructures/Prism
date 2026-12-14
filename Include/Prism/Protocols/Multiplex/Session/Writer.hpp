/**
 * @file Writer.hpp
 * @brief 多路复用会话的唯一 writer 和写入预算职责。
 * @details 写入在会话执行器上串行推进。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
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

    /**
     * @brief 写入一个帧缓冲并保留底层终态。
     * @param Raw 按值持有的底层传输共享句柄。
     * @param Buffer 待写入帧，须保持有效且不变至协程完成。
     * @return 等待写入结束；返回协议错误与传输终态，成功时两项均成功。
     * @details 失败优先；零字节或超报为 BrokenPipe。
     */
    [[nodiscard]] auto WriteFrame(SharedIoTransport Raw, std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<FrameWriteResult>;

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
            const auto Part = co_await Plane->ReadSome(Buffer.subspan(Total));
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
            const auto Part = co_await Plane->WriteSome(Bytes.subspan(Offset));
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
        const bool AllowControlSlack)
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
            if (AllowControlSlack)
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
    inline auto Session<C, Memory>::RawWrite(std::vector<std::uint8_t> Frame, const bool AllowControlSlack)
        -> Net::awaitable<ProtocolEc>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        ProtocolEc ErrorCode;
        auto Request = EnqueueWrite(std::move(Frame), ErrorCode, AllowControlSlack);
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
        if (WriterRunning_ || SessionClosed_ || !PlaneReady_)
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
        (void)Request->Completion.try_send(boost::system::error_code{}, ErrorCode);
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
