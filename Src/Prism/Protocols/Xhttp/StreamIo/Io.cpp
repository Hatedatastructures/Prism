/**
 * @file Io.cpp
 * @brief XHTTP Stream-one 传输状态实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Xhttp/StreamIo/Io.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{
    StreamIo::StreamIo(Options Value)
        : IoTransport(Value.Executor), Ex_(std::move(Value.Executor)),
          Writer_(std::make_shared<Detail::WriteQueue>(Ex_, std::move(Value.Write), std::move(Value.Finish))),
          CloseOwner_(std::move(Value.CloseOwner)), Notify_(Ex_, 1), ConsumeCredit_(std::move(Value.Consume))
    {
    }

    [[nodiscard]] auto StreamIo::Executor() const
        -> ExecutorType
    {
        return Ex_;
    }

    [[nodiscard]] auto StreamIo::CloseFailure() const noexcept
        -> Prism::Fault::Failure
    {
        return CloseFailure_;
    }

    auto StreamIo::RecordCloseFailure(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (CloseFailure_.Succeeded() && Failure.Failed())
            CloseFailure_ = Failure;
    }

    auto StreamIo::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        Initiate<ReadWork>(ReadInput{Owner(), Buffer}, std::move(Handler));
    }

    auto StreamIo::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        Initiate<WriteWork>(WriteInput{Owner(), Buffer}, std::move(Handler));
    }

    auto StreamIo::StartWriteShutdown(Completion Handler)
        -> void
    {
        Initiate<ShutdownWork>(ShutdownInput{Owner()}, std::move(Handler));
    }

    [[nodiscard]] auto StreamIo::OnClose()
        -> ControlResult
    {
        return CloseLocal();
    }

    [[nodiscard]] auto StreamIo::OnCancel()
        -> ControlResult
    {
        return OnClose();
    }

    [[nodiscard]] auto StreamIo::Finish()
        -> Net::awaitable<WriteResult>
    {
        return Writer_->Finish();
    }

    [[nodiscard]] auto StreamIo::DrainWriter()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Writer_->Drain();
    }

    [[nodiscard]] auto StreamIo::WriterIsRetired() const noexcept
        -> bool
    {
        return Writer_->IsRetired();
    }

    [[nodiscard]] auto StreamIo::NextLayer() noexcept
        -> IoTransport*
    {
        return nullptr;
    }

    [[nodiscard]] auto StreamIo::NextLayer() const noexcept
        -> const IoTransport*
    {
        return nullptr;
    }

    void StreamIo::Push(std::span<const std::byte> Data)
    {
        if (Closed_ || DrainTerminal_ || TerminalError_ || Data.empty())
        {
            return;
        }
        if (Data.size() > ReceiveLimit - BufferedBytes_)
        {
            (void)Diagnose::Error("XhttpReceiveChannelFull Action=CloseStream");
            const auto Closed = Close();
            if (!Closed)
            {
                RecordCloseFailure(Closed.error());
                Writer_->Close();
                NotifyError(Prism::Fault::ToNative(Closed.error()));
            }
            return;
        }
        constexpr std::size_t ChunkLimit = 64U * 1024U;
        constexpr std::size_t InitialReserve = 16U * 1024U;
        std::size_t Offset = 0U;
        while (Offset < Data.size())
        {
            if (Rx_.empty() || Rx_.back().size() >= ChunkLimit)
            {
                if (!SpareRxPool_.empty())
                {
                    auto Recycled = std::move(SpareRxPool_.back());
                    SpareRxPool_.pop_back();
                    Recycled.clear();
                    Rx_.push_back(std::move(Recycled));
                }
                else
                {
                    Rx_.emplace_back();
                    const auto Initial =
                        (std::min)(ChunkLimit, (std::max)(InitialReserve, Data.size() - Offset));
                    Rx_.back().reserve(Initial);
                }
            }
            auto& Chunk = Rx_.back();
            const auto Count = (std::min)(ChunkLimit - Chunk.size(), Data.size() - Offset);
            const auto Part = Data.subspan(Offset, Count);
            Chunk.insert(Chunk.end(), Part.begin(), Part.end());
            Offset += Count;
        }
        BufferedBytes_ += Data.size();
        (void)Notify_.try_send(boost::system::error_code{});
    }

    void StreamIo::NotifyEof()
    {
        if (!Closed_ && !DrainTerminal_ && !TerminalError_ && !RemoteEofSeen_)
        {
            RemoteEofSeen_ = true;
            EofPending_ = true;
            (void)Notify_.try_send(boost::system::error_code{});
        }
    }

    void StreamIo::NotifyError(std::error_code ErrorCode)
    {
        if (TerminalError_ || DrainTerminal_)
        {
            PreserveAcceptedDataForOutputFailure_ = false;
            return;
        }
        if (RemoteEofSeen_ && !Closed_)
        {
            if (!ErrorCode)
                ErrorCode = std::make_error_code(std::errc::protocol_error);
            NotifyReadTerminal(Prism::Fault::FromNative(ErrorCode));
            return;
        }
        PreserveAcceptedDataForOutputFailure_ = false;
        TerminalError_ = ErrorCode;
        if (!TerminalError_)
            TerminalError_ = std::make_error_code(std::errc::protocol_error);
        Rx_.clear();
        std::vector<std::vector<std::byte>>{}.swap(SpareRxPool_);
        RxOffset_ = 0;
        BufferedBytes_ = 0;
        (void)Notify_.try_send(boost::system::error_code{});
    }

    void StreamIo::PreserveAcceptedDataForOutputFailure()
    {
        if (!Closed_ && !TerminalError_ && !DrainTerminal_)
        {
            PreserveAcceptedDataForOutputFailure_ = true;
        }
    }

    void StreamIo::NotifyOutputFailure(Prism::Fault::Failure Failure)
    {
        if (PreserveAcceptedDataForOutputFailure_)
        {
            PreserveAcceptedDataForOutputFailure_ = false;
            NotifyReadTerminal(Failure);
            return;
        }
        NotifyError(Prism::Fault::ToNative(Failure));
    }

    void StreamIo::NotifyReadTerminal(Prism::Fault::Failure Failure)
    {
        if (TerminalError_ || DrainTerminal_ || Closed_)
        {
            return;
        }
        PreserveAcceptedDataForOutputFailure_ = false;
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::WouldBlock};
        TerminalError_ = Prism::Fault::ToNative(Failure);
        DrainTerminal_ = true;
        Eof_ = false;
        EofPending_ = false;
        (void)Notify_.try_send(boost::system::error_code{});
        Writer_->Close();
    }

    [[nodiscard]] auto StreamIo::DrainTerminalPending() const noexcept
        -> bool
    {
        return DrainTerminal_;
    }

    void StreamIo::BindStream(std::int32_t StreamId)
    {
        if (Closed_ || TerminalError_ || StreamId_ >= 0)
        {
            return;
        }
        StreamId_ = StreamId;
        const auto Weak = std::weak_ptr<StreamIo>(Owner());
        Writer_->BindStream(StreamId,
            [Weak](Prism::Fault::Failure Failure)
            {
                if (const auto State = Weak.lock())
                {
                    State->NotifyError(Prism::Fault::ToNative(Failure));
                    (void)State->CloseLocal();
                }
            });
    }

    [[nodiscard]] auto StreamIo::Owner()
        -> std::shared_ptr<StreamIo>
    {
        return std::static_pointer_cast<StreamIo>(IoTransport::shared_from_this());
    }

    namespace
    {
        /**
         * @brief 共享持有 XHTTP 传输并直接驱动中继读写。
         * @details 支持部分读写和写半关闭。
         */
        class XhttpRelayByteStream final : public Prism::Transport::ByteStream
        {
        public:
            explicit XhttpRelayByteStream(std::shared_ptr<StreamIo> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
                -> std::optional<Prism::IoResult> override
            {
                return Owner_->TryReadPartialSync(Buffer);
            }

            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                std::error_code Error;
                const auto Count = co_await Owner_->ReadPartial(Buffer, Error);
                co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
            }

            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                Prism::Fault::Failure Failure;
                const auto Count = co_await Owner_->WritePartial(Buffer, Failure);
                co_return Prism::IoResult{Count, Failure};
            }

            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult> override
            {
                const auto Failure = co_await Owner_->ShutdownPartial();
                if (Failure.Failed())
                {
                    co_return std::unexpected(Failure);
                }
                co_return ControlResult{};
            }

            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            std::shared_ptr<StreamIo> Owner_;
        };
    } // namespace

    auto StreamIo::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            if (Closed_ || TerminalError_)
            {
                return {};
            }
            return std::make_unique<XhttpRelayByteStream>(Owner());
        }
        catch (...)
        {
            return {};
        }
    }

    auto StreamIo::CloseLocal()
        -> ControlResult
    {
        if (Closed_)
        {
            if (CloseFailure_.Failed())
            {
                return std::unexpected(CloseFailure_);
            }
            return {};
        }
        Closed_ = true;
        PreserveAcceptedDataForOutputFailure_ = false;
        if (!DrainTerminal_)
        {
            Rx_.clear();
            std::vector<std::vector<std::byte>>{}.swap(SpareRxPool_);
            RxOffset_ = 0;
            BufferedBytes_ = 0;
        }
        Notify_.cancel();
        Writer_->Close();
        const auto Failure = NotifyOwnerClose();
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        return {};
    }

    auto StreamIo::CopyReady(std::span<std::byte> Buffer)
        -> std::size_t
    {
        constexpr std::size_t MaxRetainedChunkBytes = 64U * 1024U;
        constexpr std::size_t MaxSpareChunks = 4U;
        std::size_t Total = 0U;
        while (!Rx_.empty() && Total < Buffer.size())
        {
            auto& Front = Rx_.front();
            const auto Count = (std::min)(Buffer.size() - Total, Front.size() - RxOffset_);
            std::memcpy(Buffer.data() + Total, Front.data() + RxOffset_, Count);
            RxOffset_ += Count;
            Total += Count;
            if (RxOffset_ == Front.size())
            {
                if (SpareRxPool_.size() < MaxSpareChunks && Front.capacity() != 0U &&
                    Front.capacity() <= MaxRetainedChunkBytes)
                {
                    Front.clear();
                    try
                    {
                        SpareRxPool_.push_back(std::move(Front));
                    }
                    catch (...)
                    {
                    }
                }
                Rx_.pop_front();
                RxOffset_ = 0U;
            }
        }
        BufferedBytes_ -= Total;
        return Total;
    }

    auto StreamIo::TryReadPartialSync(std::span<std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        if (TerminalError_ && !DrainTerminal_)
            return Prism::IoResult{0U, Prism::Fault::FromNative(TerminalError_)};
        if (Rx_.empty())
        {
            if (TerminalError_ && DrainTerminal_)
                return Prism::IoResult{0U, Prism::Fault::FromNative(TerminalError_)};
            if (Closed_ && !DrainTerminal_)
                return Prism::IoResult{0U, Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected))};
            if (Eof_ || EofPending_)
            {
                EofPending_ = false;
                Eof_ = true;
                return Prism::IoResult{0U, Prism::Fault::FromNative(make_error_code(Error::UnexpectedEof))};
            }
            return std::nullopt;
        }
        const auto N = CopyReady(Buffer);
        std::error_code ErrorCode;
        if (ConsumeCredit_ && !DrainTerminal_)
        {
            try
            {
                const auto Credit = ConsumeCredit_(N);
                if (!Credit)
                {
                    const bool ShouldDeferCreditFailure =
                        N != 0U && (DrainTerminal_ || (RemoteEofSeen_ && !Closed_));
                    if (ShouldDeferCreditFailure)
                        NotifyReadTerminal(Credit.error());
                    else
                        ErrorCode = Prism::Fault::ToNative(Credit.error());
                }
            }
            catch (...)
            {
                ErrorCode = Prism::Fault::ToNative(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }
        return Prism::IoResult{N, Prism::Fault::FromNative(ErrorCode)};
    }

    [[nodiscard]] auto StreamIo::ReadPartial(std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        if (Buffer.empty())
        {
            ErrorCode.clear();
            co_return 0;
        }
        if (TerminalError_ && !DrainTerminal_)
        {
            ErrorCode = TerminalError_;
            co_return 0;
        }
        while (Rx_.empty())
        {
            if (TerminalError_)
            {
                ErrorCode = TerminalError_;
                co_return 0;
            }
            if (Closed_ && !DrainTerminal_)
            {
                ErrorCode = std::make_error_code(std::errc::not_connected);
                co_return 0;
            }
            if (Eof_ || EofPending_)
            {
                EofPending_ = false;
                Eof_ = true;
                ErrorCode = make_error_code(Error::UnexpectedEof);
                co_return 0;
            }
            Notify_.reset();
            boost::system::error_code ChEc;
            co_await Notify_.async_receive(Net::redirect_error(Net::use_awaitable, ChEc));
            if (ChEc)
            {
                if (TerminalError_)
                {
                    ErrorCode = TerminalError_;
                    co_return 0;
                }
                ErrorCode = std::make_error_code(std::errc::not_connected);
                co_return 0;
            }
            if (TerminalError_ && !DrainTerminal_)
            {
                ErrorCode = TerminalError_;
                co_return 0;
            }
        }
        const auto N = CopyReady(Buffer);
        ErrorCode.clear();
        if (ConsumeCredit_ && !DrainTerminal_)
        {
            const auto Credit = ConsumeCredit_(N);
            if (!Credit)
            {
                // 已接收的尾段先交付；锁存终态时保留回调可能已记录的首因。
                const bool ShouldDeferCreditFailure =
                    N != 0U && (DrainTerminal_ || (RemoteEofSeen_ && !Closed_));
                if (ShouldDeferCreditFailure)
                    NotifyReadTerminal(Credit.error());
                else
                    ErrorCode = Prism::Fault::ToNative(Credit.error());
            }
        }
        co_return N;
    }

    [[nodiscard]] auto StreamIo::WritePartial(std::span<const std::byte> Buffer,
        Prism::Fault::Failure& Failure)
        -> Net::awaitable<std::size_t>
    {
        if (Buffer.empty())
        {
            Failure = {};
            co_return 0;
        }
        if (TerminalError_)
        {
            Failure = Prism::Fault::FromNative(TerminalError_);
            co_return 0;
        }
        if (Closed_ || DrainTerminal_)
        {
            Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
            co_return 0;
        }
        const auto Written = co_await Writer_->Write(Buffer);
        Failure = Written.Failure;
        co_return Written.Bytes;
    }

    [[nodiscard]] auto StreamIo::ShutdownPartial()
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (TerminalError_)
            co_return Prism::Fault::FromNative(TerminalError_);
        if (Closed_ || StreamId_ < 0)
        {
            co_return Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
        }
        const auto Result = co_await Finish();
        if (!Result)
            co_return Result.error();
        co_return Prism::Fault::Failure{};
    }

    auto StreamIo::NotifyOwnerClose() noexcept
        -> Prism::Fault::Failure
    {
        if (!CloseOwner_)
        {
            return {};
        }
        auto Callback = std::move(CloseOwner_);
        try
        {
            const auto Failure = Callback();
            RecordCloseFailure(Failure);
            if (Failure.Failed())
                NotifyError(Prism::Fault::ToNative(Failure));
            return Failure;
        }
        catch (...)
        {
            const auto Typed = Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordCloseFailure(Typed);
            NotifyError(Prism::Fault::ToNative(Typed));
            return Typed;
        }
    }
} // namespace Prism::Xhttp::Detail
