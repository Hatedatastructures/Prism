/**
 * @file GrpcLoop.cpp
 * @brief Gun gRPC 帧前缀编码、HTTP/2 事件回调与读写循环实现。
 */
#include <Prism/Protocols/Gun/Detail/Pipe.hpp>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Gun/GrpcApi.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Gun::Grpc::Detail
{
    namespace
    {
        constexpr auto GrpcMessageHeaderBytes = std::size_t{5U};
        constexpr auto TunFieldBytes = std::size_t{1U};
        constexpr auto WirePrefixCapacity = GrpcMessageHeaderBytes + TunFieldBytes + Prism::Gun::MaxVarintLen;

        /** @brief 保存 gRPC 消息构建前缀及其长度。 */
        struct WirePrefix final
        {
            std::array<std::byte, WirePrefixCapacity> Bytes{};
            std::size_t Size{0};
        };

        /** @brief 把普通或 Tun gRPC 消息头构建为栈内前缀，消除整帧 double copy。 */
        [[nodiscard]] auto EncodeWirePrefix(const std::size_t PayloadBytes, const bool TunEnvelope)
            -> WirePrefix
        {
            constexpr auto MaxLength = (std::numeric_limits<std::uint32_t>::max)();
            if (PayloadBytes > MaxLength)
                return {};

            WirePrefix Result;
            auto EnvelopeBytes = PayloadBytes;
            if (TunEnvelope)
            {
                std::array<std::uint8_t, Prism::Gun::MaxVarintLen> Varint{};
                const auto VarintSize =
                    Prism::Gun::EncodeVarint(static_cast<std::uint32_t>(PayloadBytes), Varint);
                if (VarintSize == 0U)
                    return {};
                const auto TunOverhead = TunFieldBytes + VarintSize;
                if (PayloadBytes > MaxLength - TunOverhead)
                    return {};
                EnvelopeBytes += TunOverhead;
                Result.Bytes[GrpcMessageHeaderBytes] = std::byte{0x0A};
                for (std::size_t Index = 0U; Index < VarintSize; ++Index)
                {
                    Result.Bytes[GrpcMessageHeaderBytes + TunFieldBytes + Index] =
                        static_cast<std::byte>(Varint[Index]);
                }
                Result.Size = GrpcMessageHeaderBytes + TunOverhead;
            }
            else
            {
                Result.Size = GrpcMessageHeaderBytes;
            }

            const auto Length = static_cast<std::uint32_t>(EnvelopeBytes);
            Result.Bytes[0] = std::byte{0};
            Result.Bytes[1] = static_cast<std::byte>((Length >> 24U) & 0xFFU);
            Result.Bytes[2] = static_cast<std::byte>((Length >> 16U) & 0xFFU);
            Result.Bytes[3] = static_cast<std::byte>((Length >> 8U) & 0xFFU);
            Result.Bytes[4] = static_cast<std::byte>(Length & 0xFFU);
            return Result;
        }

        /**
         * @brief 借用写泵的数据面。
         * @param Wire 写泵；调用方须保活写泵至借用结束。
         * @return 数据面指针；写泵或数据面为空时返回空指针。
         */
        [[nodiscard]] auto ReadablePlane(const std::shared_ptr<Prism::Http2::Detail::WirePump>& Wire) noexcept
            -> Prism::Transport::ByteStream*
        {
            if (Wire)
            {
                return Wire->Plane();
            }
            return nullptr;
        }

        /**
         * @brief 尝试在预算内同步读取一段 wire 字节。
         * @param Plane 借用的数据面指针；为空时返回 IoError。
         * @param Buffer 借用的读取缓冲。
         * @param[in,out] SyncReads 连续同步读取计数。
         * @return 同步取得结果或数据面缺失时返回值，否则返回空。
         */
        [[nodiscard]] auto TryReadGrpcWireSync(Prism::Transport::ByteStream* Plane,
            std::span<std::byte> Buffer, std::size_t& SyncReads) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (!Plane)
            {
                return Prism::IoResult{0U, {Prism::Fault::Code::IoError}};
            }
            if (SyncReads < 4U)
            {
                if (const auto Sync = Plane->TryReadSomeSync(Buffer))
                {
                    ++SyncReads;
                    return Sync;
                }
            }
            SyncReads = 0U;
            return std::nullopt;
        }
    } // namespace

    auto GrpcPipe::WritePartial(std::span<const std::byte> Buffer, std::error_code& Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        co_await Net::dispatch(Executor(), Net::use_awaitable);
        const bool TerminalWrite = ReadTerminal_ && ReadTerminal_->Code != Prism::Fault::Code::Eof;
        const bool HasProcessingFailure = ProcessingFailure_.Failed();
        if (Closed_ || LocalEnded_ || !ReadyOk_ || StreamId_ <= 0 || TerminalWrite || HasProcessingFailure ||
            ResetReceived_ || WriterFailed_)
        {
            auto Failure = Activity_->Failure();
            if (HasProcessingFailure)
            {
                if (!Failure.Failed())
                    Failure = ProcessingFailure_;
            }
            else if (TerminalWrite)
                Failure = *ReadTerminal_;
            else if (!ResetReceived_ && WriterFailed_)
                Failure = WriterFailure_;
            if (Failure.Failed())
            {
                Error = Prism::Fault::ToNative(Failure);
            }
            else
            {
                Error = std::make_error_code(std::errc::broken_pipe);
            }
            co_return 0;
        }
        const auto Prefix = EncodeWirePrefix(Buffer.size(), TunEnvelope_);
        if (Prefix.Size == 0U)
        {
            Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::OversizedMsg});
            co_return 0;
        }
        // 同一数据事件保持 gRPC 前缀与正文的顺序；正文借用直到全部装配完成。
        const auto Written = co_await Wire_->WriteDataParts(StreamId_,
            std::span<const std::byte>(Prefix.Bytes).first(Prefix.Size), Buffer);
        if (Written.Failure.Failed())
        {
            auto Failure = Written.Failure;
            if (ProcessingFailure_.Failed())
            {
                const auto First = Activity_->Failure();
                if (First.Failed())
                {
                    Failure = First;
                }
                else
                {
                    Failure = ProcessingFailure_;
                }
            }
            Error = Prism::Fault::ToNative(Failure);
            if (Written.Bytes > Prefix.Size)
            {
                co_return Written.Bytes - Prefix.Size;
            }
            using WrittenCount = decltype(Written.Bytes - Prefix.Size);
            co_return WrittenCount{0};
        }
        co_return Buffer.size();
    }

    auto GrpcPipe::HandleHeaders(const std::int32_t StreamId, const H2::HeaderList& Headers,
        const bool EndStream)
        -> void
    {
        const auto Request = ParseRequestHeaders(Headers);
        if (StreamId_ > 0 || EndStream)
        {
            const auto Reset = Session_->ResetStream(StreamId, H2::ErrorProtocol);
            if (!Reset)
            {
                RecordFailure(Reset.error());
                RecordControlFailure(Close());
            }
            return;
        }
        if (!Request || Request->Path != Config_.Path)
        {
            const auto Response = Session_->SubmitHeaders(StreamId,
                {{":status", "415"}, {"content-type", "application/grpc"}}, false);
            const auto Trailers = Session_->SubmitHeaders(StreamId, MakeResponseTrailers(12), true);
            if (!Response || !Trailers)
            {
                auto Failure = Prism::Fault::Failure{};
                if (!Response)
                    Failure = Response.error();
                else
                    Failure = Trailers.error();
                RecordFailure(Failure);
                RecordControlFailure(Close());
                SignalReady(Failure);
                return;
            }
            SignalReady({Prism::Fault::Code::ProtocolError});
            return;
        }
        StreamId_ = StreamId;
        const auto SubmitResult = Session_->SubmitHeaders(StreamId, MakeResponseHeaders(), false);
        if (!SubmitResult)
            SignalReady(SubmitResult.error());
        else
            SignalReady({});
    }

    auto GrpcPipe::HandleData(const std::int32_t StreamId, const std::span<const std::byte> Data)
        -> void
    {
        if (StreamId != StreamId_)
        {
            return;
        }
        std::vector<std::vector<std::byte>> Messages;
        bool Decoded = Decoder_.Feed(Data, Messages);
        constexpr std::size_t MaxRxQueueBytes = 4U * 1024U * 1024U;
        std::size_t QueuedBytes = 0U;
        for (const auto& Existing : RxQueue_)
        {
            QueuedBytes += Existing.size();
        }
        for (auto& Message : Messages)
        {
            std::vector<std::byte> Item;
            if (auto TunMessage = DecodeTunMessage(Message))
            {
                TunEnvelope_ = true;
                Item = std::move(*TunMessage);
            }
            else
            {
                Item = std::move(Message);
            }
            if (Item.size() > MaxRxQueueBytes || QueuedBytes > MaxRxQueueBytes - Item.size())
            {
                Decoded = false;
                break;
            }
            QueuedBytes += Item.size();
            RxQueue_.push_back(std::move(Item));
        }
        if (!Decoded)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::ProtocolError};
            ProcessingFailure_ = Failure;
            if (!ReadTerminal_)
                ReadTerminal_ = Failure;
            RecordFailure(Failure);
            const auto Reset = Session_->ResetStream(StreamId, H2::ErrorProtocol);
            if (!Reset)
                RecordFailure(Reset.error());
            RemoteEnded_ = true;
        }
        if (!Messages.empty() || !Decoded)
        {
            (void)RxNotify_.try_send(boost::system::error_code{});
        }
    }

    auto GrpcPipe::HandleStreamClose(const H2::StreamReceiveClosure& Closure)
        -> void
    {
        if (Closure.StreamId != StreamId_)
        {
            return;
        }
        if (Closure.Kind == H2::StreamReceiveClosureKind::EndStream)
        {
            RemoteEnded_ = true;
            if (!Decoder_.Empty())
            {
                ProcessingFailure_ = {Prism::Fault::Code::ProtocolError};
                RecordFailure(ProcessingFailure_);
                if (!ReadTerminal_)
                    ReadTerminal_ = ProcessingFailure_;
            }
            else if (!ReadTerminal_)
                ReadTerminal_ = Prism::Fault::Failure{Prism::Fault::Code::Eof};
            (void)RxNotify_.try_send(boost::system::error_code{});
            return;
        }
        auto Code = Prism::Fault::Code::ProtocolError;
        if (Closure.ErrorCode == H2::ErrorNoError)
            Code = Prism::Fault::Code::ConnectionReset;
        const Prism::Fault::Failure Failure{Code};
        if (!ReadTerminal_)
            ReadTerminal_ = Failure;
        RemoteEnded_ = true;
        ResetReceived_ = true;
        RecordFailure(Failure);
        if (Wire_)
            Wire_->NotifyInputClosed(Failure);
        // 关闭专属下层并停止驱动；wrapper 保留准入以先交完已解析队列。
        RecordControlFailure(Lower_->Close());
        (void)RxNotify_.try_send(boost::system::error_code{});
    }

    auto GrpcPipe::FinishReadFailure()
        -> void
    {
        SignalReady(ProcessingFailure_);
        if (!ReadyOk_ || StreamId_ <= 0)
        {
            RecordControlFailure(Close());
            return;
        }
        if (!ReadTerminal_)
            ReadTerminal_ = ProcessingFailure_;
        if (Wire_)
        {
            Wire_->NotifyInputClosed(ProcessingFailure_);
            if (Session_->PendingOutputBytes() != 0U)
            {
                const auto Flushed = Wire_->PostControl();
                if (!Flushed)
                    RecordFailure(Flushed.error());
            }
        }
        StopWritesForReadFailure();
        (void)RxNotify_.try_send(boost::system::error_code{});
    }

    auto GrpcPipe::StopWritesForReadFailure() noexcept
        -> void
    {
        if (!Wire_)
            return;
        const auto HadPending = Wire_->CancelPending();
        Wire_->Close();
        if (!HadPending)
            return;
        try
        {
            RecordControlFailure(Lower_->Cancel());
        }
        catch (...)
        {
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto GrpcPipe::ReadLoop()
        -> Net::awaitable<void>
    {
        Session_->SendSettings(H2::WideDataSettings);
        // SETTINGS 经优先控制通道立即移交泵：不等待物理写，读驱动绝不因 wire 背压挂起。
        const auto SettingsFlushed = Wire_->PostControl();
        if (!SettingsFlushed)
        {
            SignalReady(SettingsFlushed.error());
            co_return;
        }
        std::vector<std::byte> Buffer(65536U);
        std::size_t SyncReads = 0U;
        while (!Closed_ && Lower_->IsOpen())
        {
            ReadInFlight_ = true;
            auto* Plane = ReadablePlane(Wire_);
            Prism::IoResult Part;
            if (const auto SyncPart = TryReadGrpcWireSync(Plane, Buffer, SyncReads))
                Part = *SyncPart;
            else
                Part = co_await Plane->ReadSome(Buffer);
            ReadInFlight_ = false;
            const bool HadReadTerminal = ReadTerminal_.has_value();
            const auto Step = ProcessGrpcReadCompletion(*Session_,
                GrpcReadCompletion{std::span<const std::byte>(Buffer), Part});
            if (Closed_)
                co_return;
            if (Step.LowerTerminal && Step.Failure.Code == Prism::Fault::Code::Eof && !Decoder_.Empty() &&
                ProcessingFailure_.Succeeded())
            {
                ProcessingFailure_ = {Prism::Fault::Code::ProtocolError};
                if (!ReadTerminal_ || ReadTerminal_->Code == Prism::Fault::Code::Eof)
                    ReadTerminal_ = ProcessingFailure_;
                RecordFailure(ProcessingFailure_);
                RemoteEnded_ = true;
            }
            if (ProcessingFailure_.Failed())
            {
                FinishReadFailure();
                co_return;
            }
            if (ResetReceived_)
                co_return;
            const bool CancelRequested = std::exchange(CancelPendingRead_, false);
            if (CancelRequested &&
                (Step.Failure.Code == Prism::Fault::Code::Canceled ||
                    Step.Failure.Native == std::errc::operation_canceled))
                continue;
            if (Step.Terminal)
            {
                const bool HasProcessingFailure = !Step.LowerTerminal && Part.Bytes != 0U;
                if (HasProcessingFailure)
                {
                    ProcessingFailure_ = Step.Failure;
                    const bool HasNewEof =
                        !HadReadTerminal && ReadTerminal_ && ReadTerminal_->Code == Prism::Fault::Code::Eof;
                    if (HasNewEof)
                        ReadTerminal_ = Step.Failure;
                    FinishReadFailure();
                    co_return;
                }
                if (Step.LowerTerminal && ReadySignaled_ && ReadyOk_)
                {
                    // 同次 Feed 产生的 END_STREAM 尚未交给调用者；同读下层终态
                    // 包含更完整的因果信息。此前已发布的流终态仍保持粘滞。
                    if (!ReadTerminal_ ||
                        (!HadReadTerminal && ReadTerminal_->Code == Prism::Fault::Code::Eof))
                        ReadTerminal_ = Step.Failure;
                    if (Wire_)
                        Wire_->NotifyInputClosed(Step.Failure);
                    if (Step.Failure.Code != Prism::Fault::Code::Eof)
                    {
                        RecordFailure(Step.Failure);
                    }
                    else if (Session_->PendingOutputBytes() != 0U)
                    {
                        // 同读 EOF 前，response headers 等控制帧仍须先交给写泵。
                        const auto Flushed = Wire_->PostControl();
                        if (!Flushed)
                        {
                            RecordFailure(Flushed.error());
                            RecordControlFailure(Lower_->Close());
                        }
                    }
                    (void)RxNotify_.try_send(boost::system::error_code{});
                    co_return;
                }
                SignalReady(Step.Failure);
                if (!Step.LowerTerminal || !ReadyOk_)
                {
                    RecordControlFailure(Close());
                }
                co_return;
            }
            if (Session_->PendingOutputBytes() != 0)
            {
                const auto Flushed = Wire_->PostControl();
                if (!Flushed)
                {
                    SignalReady(Flushed.error());
                    if (ReadTerminal_)
                        RecordControlFailure(Lower_->Close());
                    else
                        RecordControlFailure(Close());
                    co_return;
                }
            }
        }
        if (!Closed_ && !ReadTerminal_)
        {
            SignalReady({Prism::Fault::Code::Eof});
            RecordControlFailure(Close());
        }
    }

    auto GrpcPipe::WriteLoop()
        -> Net::awaitable<void>
    {
        // 等待关闭信号后排空 wire 泵，再结束 activity driver 计数。
        while (!Closed_ && !(Wire_ && Wire_->IsRetired()))
        {
            boost::system::error_code Error;
            co_await CloseNotify_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                break;
        }
        const auto Drained = co_await Wire_->Drain();
        if (!Drained)
        {
            RecordFailure(Drained.error());
        }
        co_return;
    }

} // namespace Prism::Gun::Grpc::Detail
