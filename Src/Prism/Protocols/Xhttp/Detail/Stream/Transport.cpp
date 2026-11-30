/**
 * @file Transport.cpp
 * @brief XHTTP Stream-one 传输状态实现。
 */
#include <Prism/Protocols/Xhttp/Detail/Stream/Transport.hpp>

#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Foundation/Error.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <exception>
#include <memory>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>


namespace Prism::Xhttp::Detail
{
    XhttpTransport::XhttpTransport(Options Value)
        : Transmission(Value.Executor),
          Ex_(std::move(Value.Executor)),
          Writer_(std::make_shared<Detail::StreamWriteQueue>(
              Ex_, std::move(Value.Write), std::move(Value.Finish))),
          CloseOwner_(std::move(Value.CloseOwner)),
          Notify_(Ex_, 64), ConsumeCredit_(std::move(Value.Consume))
    {
    }

    [[nodiscard]] auto XhttpTransport::Executor() const -> ExecutorType
    {
        return Ex_;

    }

    [[nodiscard]] auto XhttpTransport::CloseFailure() const noexcept -> Prism::Fault::Failure
    {
        return CloseFailure_;

    }

    auto XhttpTransport::RecordCloseFailure(const Prism::Fault::Failure Failure) noexcept -> void
    {
        if (CloseFailure_.Succeeded() && Failure.Failed()) CloseFailure_ = Failure;

    }

    auto XhttpTransport::StartRead(std::span<std::byte> Buffer, Completion Handler) -> void
    {
        Initiate<ReadWork>(ReadInput{Owner(), Buffer}, std::move(Handler));

    }

    auto XhttpTransport::StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void
    {
        Initiate<WriteWork>(WriteInput{Owner(), Buffer}, std::move(Handler));

    }

    auto XhttpTransport::StartWriteShutdown(Completion Handler) -> void
    {
        Initiate<ShutdownWork>(ShutdownInput{Owner()}, std::move(Handler));

    }

    [[nodiscard]] auto XhttpTransport::OnClose() -> ControlResult
    {
        return CloseLocal();

    }

    [[nodiscard]] auto XhttpTransport::OnCancel() -> ControlResult
    {
        return OnClose();

    }

    [[nodiscard]] auto XhttpTransport::Finish() -> Net::awaitable<WriteResult>
    {
        return Writer_->Finish();

    }

    [[nodiscard]] auto XhttpTransport::DrainWriter()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Writer_->Drain();

    }

    [[nodiscard]] auto XhttpTransport::WriterIsRetired() const noexcept -> bool
    {
        return Writer_->IsRetired();

    }

    [[nodiscard]] auto XhttpTransport::NextLayer() noexcept -> Transmission *
    {
        return nullptr;

    }

    [[nodiscard]] auto XhttpTransport::NextLayer() const noexcept -> const Transmission *
    {
        return nullptr;

    }

    void XhttpTransport::Push(std::span<const std::byte> Data)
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
        if (!RxOverflow_.empty())
            RxOverflow_.insert(RxOverflow_.end(), Data.begin(), Data.end());
        else
        {
            std::vector<std::byte> Copy(Data.begin(), Data.end());
            if (!Notify_.try_send(boost::system::error_code{}, std::move(Copy)))
                RxOverflow_.insert(RxOverflow_.end(), Data.begin(), Data.end());
        }
        BufferedBytes_ += Data.size();

    }

    void XhttpTransport::NotifyEof()
    {
        if (!Closed_ && !DrainTerminal_ && !TerminalError_ && !Eof_ && !EofPending_)
        {
            if (!RxOverflow_.empty() || !Notify_.try_send(boost::system::error_code{}, std::vector<std::byte>{}))
            {
                EofPending_ = true;
            }
        }

    }

    void XhttpTransport::NotifyError(std::error_code ErrorCode)
    {
        if (TerminalError_ || DrainTerminal_)
        {
            PreserveAcceptedDataForOutputFailure_ = false;
            return;
        }
        PreserveAcceptedDataForOutputFailure_ = false;
        TerminalError_ = ErrorCode;
        if (!TerminalError_)
            TerminalError_ = std::make_error_code(std::errc::protocol_error);
        (void)Notify_.try_send(boost::system::error_code{}, std::vector<std::byte>{});

    }

    void XhttpTransport::PreserveAcceptedDataForOutputFailure()
    {
        if (!Closed_ && !TerminalError_ && !DrainTerminal_)
        {
            PreserveAcceptedDataForOutputFailure_ = true;
        }

    }

    void XhttpTransport::NotifyOutputFailure(Prism::Fault::Failure Failure)
    {
        if (PreserveAcceptedDataForOutputFailure_)
        {
            PreserveAcceptedDataForOutputFailure_ = false;
            NotifyReadTerminal(Failure);
            return;
        }
        NotifyError(Prism::Fault::ToNative(Failure));

    }

    void XhttpTransport::NotifyReadTerminal(Prism::Fault::Failure Failure)
    {
        if (TerminalError_ || DrainTerminal_ || Closed_)
        {
            return;
        }
        PreserveAcceptedDataForOutputFailure_ = false;
        if (Failure.Succeeded()) Failure = {Prism::Fault::Code::WouldBlock};
        TerminalError_ = Prism::Fault::ToNative(Failure);
        DrainTerminal_ = true;
        Eof_ = false;
        EofPending_ = false;
        if (RxOverflow_.empty())
            (void)Notify_.try_send(boost::system::error_code{}, std::vector<std::byte>{});
        Writer_->Close();

    }

    [[nodiscard]] auto XhttpTransport::DrainTerminalPending() const noexcept -> bool
    {
        return DrainTerminal_;

    }

    void XhttpTransport::BindStream(std::int32_t StreamId)
    {
        if (Closed_ || TerminalError_ || StreamId_ >= 0)
        {
            return;
        }
        StreamId_ = StreamId;
        const auto Weak = std::weak_ptr<XhttpTransport>(Owner());
        Writer_->BindStream(StreamId, [Weak](Prism::Fault::Failure Failure)
        {
            if (const auto State = Weak.lock())
            {
                State->NotifyError(Prism::Fault::ToNative(Failure));
                (void)State->CloseLocal();
            }
        });

    }

    [[nodiscard]] auto XhttpTransport::Owner() -> std::shared_ptr<XhttpTransport>
    {
        return std::static_pointer_cast<XhttpTransport>(Transmission::shared_from_this());

    }

    namespace
    {
        /**
         * @brief XHTTP 稳态 relay 直通流；读写绕过前门直接驱动传输的协程体。
         * @details 所有权：借用 XhttpTransport，生存期由 relay 在 drain 前归还保证；
         *          语义与 Transmission 前门一致，包括部分读、短写与 END_STREAM 半关闭。
         */
        class XhttpRelayByteStream final : public Prism::Transport::IByteStream
        {
        public:
            explicit XhttpRelayByteStream(std::shared_ptr<XhttpTransport> Owner) noexcept
                : Owner_(std::move(Owner))
            {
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

            [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
            {
                const auto Failure = co_await Owner_->ShutdownPartial();
                if (Failure.Failed())
                {
                    co_return std::unexpected(Failure);
                }
                co_return ControlResult{};
            }

            [[nodiscard]] auto Executor() const -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            std::shared_ptr<XhttpTransport> Owner_;
        };
    } // namespace

    auto XhttpTransport::AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream>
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

    auto XhttpTransport::CloseLocal() -> ControlResult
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
        Notify_.cancel();
        Writer_->Close();
        const auto Failure = NotifyOwnerClose();
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        return {};

    }

    auto XhttpTransport::CopyReady(std::span<std::byte> Buffer) -> std::size_t
    {
        std::size_t Total = 0;
        while (Total < Buffer.size())
        {
            if (RxOffset_ < RxCurrent_.size())
            {
                const auto Count = std::min(Buffer.size() - Total, RxCurrent_.size() - RxOffset_);
                std::memcpy(Buffer.data() + Total, RxCurrent_.data() + RxOffset_, Count);
                RxOffset_ += Count;
                Total += Count;
                continue;
            }
            if (!Notify_.ready())
            {
                if (RxOverflow_.empty())
                    break;
                RxCurrent_ = std::move(RxOverflow_);
                RxOverflow_.clear();
                RxOffset_ = 0;
                continue;
            }
            boost::system::error_code Error;
            std::vector<std::byte> Block;
            const auto Got = Notify_.try_receive([&Error, &Block](boost::system::error_code Value,
                std::vector<std::byte> Data) { Error = Value; Block = std::move(Data); });
            if (!Got)
                break;
            if (Error)
            {
                TerminalError_ = static_cast<std::error_code>(Error);
                DrainTerminal_ = true;
                break;
            }
            if (Block.empty())
            {
                EofPending_ = true;
                break;
            }
            RxCurrent_ = std::move(Block);
            RxOffset_ = 0;
        }
        BufferedBytes_ -= Total;
        return Total;
    }

    [[nodiscard]] auto XhttpTransport::ReadPartial(std::span<std::byte> Buffer, std::error_code &ErrorCode)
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
        while (RxOffset_ >= RxCurrent_.size())
        {
            if (TerminalError_ && (!DrainTerminal_ || (!Notify_.ready() && RxOverflow_.empty())))
            {
                ErrorCode = TerminalError_;
                co_return 0;
            }
            if (Closed_ && !DrainTerminal_)
            {
                ErrorCode = std::make_error_code(std::errc::not_connected);
                co_return 0;
            }
            if (Eof_)
            {
                ErrorCode = make_error_code(Error::UnexpectedEof);
                co_return 0;
            }
            if (!Notify_.ready() && !RxOverflow_.empty())
            {
                RxCurrent_ = std::move(RxOverflow_);
                RxOverflow_.clear();
                RxOffset_ = 0;
                break;
            }
            if (EofPending_ && !Notify_.ready())
            {
                EofPending_ = false;
                Eof_ = true;
                ErrorCode = make_error_code(Error::UnexpectedEof);
                co_return 0;
            }
            boost::system::error_code ChEc;
            auto Block = co_await Notify_.async_receive(
                Net::redirect_error(Net::use_awaitable, ChEc));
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
            if (Block.empty())
            {
                if (TerminalError_)
                {
                    ErrorCode = TerminalError_;
                    co_return 0;
                }
                Eof_ = true;
                ErrorCode = make_error_code(Error::UnexpectedEof);
                co_return 0;
            }
            RxCurrent_ = std::move(Block);
            RxOffset_ = 0;
        }
        const auto N = CopyReady(Buffer);
        ErrorCode.clear();
        if (ConsumeCredit_ && !DrainTerminal_)
        {
            const auto Credit = co_await ConsumeCredit_(N);
            if (!Credit)
                ErrorCode = Prism::Fault::ToNative(Credit.error());
        }
        co_return N;

    }

    [[nodiscard]] auto XhttpTransport::WritePartial(
            std::span<const std::byte> Buffer,
            Prism::Fault::Failure &Failure)
            -> Net::awaitable<std::size_t>
    {
        if (Buffer.empty())
        {
            Failure = {};
            co_return 0;
        }
        if (Closed_ || DrainTerminal_ || TerminalError_)
        {
            Failure = Prism::Fault::FromNative(
                std::make_error_code(std::errc::not_connected));
            co_return 0;
        }
        const auto Written = co_await Writer_->Write(Buffer);
        Failure = Written.Failure;
        co_return Written.Bytes;

    }

    [[nodiscard]] auto XhttpTransport::ShutdownPartial() -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Closed_ || StreamId_ < 0)
        {
            co_return Prism::Fault::FromNative(
                std::make_error_code(std::errc::not_connected));
        }
        const auto Result = co_await Finish();
        if (!Result) co_return Result.error();
        co_return Prism::Fault::Failure{};

    }

    auto XhttpTransport::NotifyOwnerClose() noexcept -> Prism::Fault::Failure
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
            if (Failure.Failed()) NotifyError(Prism::Fault::ToNative(Failure));
            return Failure;
        }
        catch (...)
        {
            const auto Typed = Prism::Contract::InboundAdmission::ExceptionFailure(
                std::current_exception());
            RecordCloseFailure(Typed);
            NotifyError(Prism::Fault::ToNative(Typed));
            return Typed;
        }

    }
} // namespace Prism::Xhttp::Detail
