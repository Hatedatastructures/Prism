/**
 * @file Transport.cpp
 * @brief TrustTunnel HTTP/2 CONNECT 流传输实现
 */

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/H2Detail/Transport.hpp>

#include <boost/asio/this_coro.hpp>

namespace Prism::Trusttunnel::Detail
{
    auto H2Credit::operator()(std::int32_t StreamId, std::size_t Bytes) const
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Return({Session, Wire, StreamId, Bytes});
    }

    auto H2Credit::Return(Request Value)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Session = Value.Session.lock();
        if (!Session)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        // 归还已经消费的信用，即使 wire owner 已先退休也不能丢失账目。
        const auto Queued = Session->ConsumeData(Value.StreamId, Value.Bytes);
        const auto Wire = Value.Wire.lock();
        if (!Wire)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        if (Queued)
            co_return Wire->PostControl();
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto H2Credit::Discard(std::int32_t StreamId, std::size_t Bytes) const
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Owner = Session.lock();
        if (!Owner)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        if (!Owner->ConsumeData(StreamId, Bytes))
            return {};
        const auto Pump = Wire.lock();
        if (!Pump)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        return Pump->PostControl();
    }

    namespace
    {
        /**
         * @brief 共享持有 TrustTunnel 传输并直接驱动中继读写。
         * @details 支持部分读写和写半关闭。
         */
        class Http2RelayByteStream final : public Prism::Transport::ByteStream
        {
        public:
            explicit Http2RelayByteStream(std::shared_ptr<H2Carrier> Owner) noexcept
                : Owner_(std::move(Owner))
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
                const auto Result = co_await Owner_->WritePartial(Buffer);
                co_return Prism::IoResult{Result.Bytes, Result.Failure};
            }

            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult> override
            {
                co_return co_await Owner_->ShutdownPartial();
            }

            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            std::shared_ptr<H2Carrier> Owner_;
        };
    } // namespace

    auto H2Carrier::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            if (Closed_ || TerminalError_)
            {
                return {};
            }
            return std::make_unique<Http2RelayByteStream>(Owner());
        }
        catch (...)
        {
            return {};
        }
    }

    auto H2Carrier::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        Initiate<ReadWork>(ReadInput{Owner(), Buffer}, std::move(Handler));
    }

    auto H2Carrier::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        Initiate<WriteWork>(WriteInput{Owner(), Buffer}, std::move(Handler));
    }

    auto H2Carrier::StartWriteShutdown(Completion Handler)
        -> void
    {
        Initiate<ShutdownWork>(ShutdownInput{Owner()}, std::move(Handler));
    }

    auto H2Carrier::OnClose()
        -> ControlResult
    {
        if (Closed_)
        {
            // 输出失败时曾保留前缀供读取；最终关闭意味着未读部分改为丢弃。
            DiscardReceive();
            Notify_.cancel();
            CloseCarrier();
            if (CloseFailure_.Failed())
            {
                return std::unexpected(CloseFailure_);
            }
            return {};
        }
        CloseLocal();
        DiscardReceive();
        Notify_.cancel();
        CloseCarrier();
        if (CloseFailure_.Failed())
        {
            return std::unexpected(CloseFailure_);
        }
        return {};
    }

    auto H2Carrier::OnCancel()
        -> ControlResult
    {
        return OnClose();
    }

    auto H2Carrier::Finish()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Closed_ || Finished_ || StreamId_ < 0 || !FinishFunction_)
        {
            co_return std::unexpected(
                Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected)));
        }
        Finished_ = true;
        auto Request = std::make_shared<WriteRequest>(
            WriteRequestOptions{Executor_, StreamId_, std::span<const std::byte>{}, true});
        WriteQueue_.push_back(Request);
        StartWriter();
        boost::system::error_code WaitError;
        auto Receive = Request->Done->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        auto Result = co_await std::move(Receive);
        if (WaitError)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
        }
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    void H2Carrier::Push(std::span<const std::byte> Data)
    {
        if (Closed_ || DrainTerminal_ || TerminalError_ || Data.empty())
        {
            DiscardCredit(Data.size());
            return;
        }
        if (Data.size() > ReceiveLimit - BufferedBytes_)
        {
            DiscardCredit(Data.size());
            NotifyError({Prism::Fault::Code::ProtocolError});
            CloseLocal();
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

    void H2Carrier::NotifyEof()
    {
        RemoteEnded_ = true;
        if (!Closed_ && !TerminalError_ && !DrainTerminal_ && !Eof_)
        {
            EofPending_ = true;
            (void)Notify_.try_send(boost::system::error_code{});
        }
    }

    auto H2Carrier::NotifyError(Prism::Fault::Failure Failure)
        -> void
    {
        if (TerminalError_ || DrainTerminal_ || Closed_)
        {
            return;
        }
        TerminalError_ = Prism::Fault::ToNative(Failure);
        DrainTerminal_ = false;
        DiscardReceive();
        (void)Notify_.try_send(boost::system::error_code{});
    }

    auto H2Carrier::NotifyReadTerminal(Prism::Fault::Failure Failure)
        -> void
    {
        if (TerminalError_ || DrainTerminal_ || Closed_)
        {
            return;
        }
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::WouldBlock};
        ReadTerminalFailure_ = Failure;
        TerminalError_ = Prism::Fault::ToNative(Failure);
        DrainTerminal_ = true;
        Eof_ = false;
        EofPending_ = false;
        (void)Notify_.try_send(boost::system::error_code{});
    }

    auto H2Carrier::NotifyReset(Prism::Fault::Failure Failure)
        -> void
    {
        // H2 的 reset 路径已先归还该流所有未消费信用。
        CreditReturnedOnReset_ = true;
        NotifyReadTerminal(Failure);
        CloseLocal();
    }

    auto H2Carrier::NotifyOutputFailure(Prism::Fault::Failure Failure)
        -> void
    {
        if (WriteFailure_.Succeeded())
            WriteFailure_ = Failure;
        NotifyReadTerminal(WriteFailure_);
        CloseLocal();
    }

    auto H2Carrier::CloseCarrierForReadTerminal()
        -> Prism::Fault::Failure
    {
        if (DrainTerminal_ && !ReadHalfClosed())
        {
            CloseCarrier();
        }
        return CloseFailure_;
    }

    auto H2Carrier::CloseCarrier()
        -> void
    {
        if (CloseCarrierInvoked_)
        {
            return;
        }
        CloseCarrierInvoked_ = true;
        if (CloseFunction_)
        {
            try
            {
                const auto Closed = CloseFunction_();
                if (!Closed && CloseFailure_.Succeeded())
                    CloseFailure_ = Closed.error();
            }
            catch (...)
            {
                if (CloseFailure_.Succeeded())
                    CloseFailure_ =
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            }
        }
    }

    void H2Carrier::BindStream(std::int32_t StreamId)
    {
        if (Closed_ || StreamId_ >= 0)
        {
            return;
        }
        StreamId_ = StreamId;
        if (!PendingWrite_.empty())
        {
            QueuePendingWrite(std::move(PendingWrite_));
        }
    }

    auto H2Carrier::SetAuthority(std::string Authority)
        -> void
    {
        Authority_ = std::move(Authority);
    }

    auto H2Carrier::CloseLocal()
        -> void
    {
        if (Closed_)
            return;
        Closed_ = true;
        if (!DrainTerminal_)
        {
            DiscardReceive();
            Notify_.cancel();
        }
        Prism::Fault::Failure Failure;
        if (WriteFailure_.Failed())
        {
            Failure = WriteFailure_;
        }
        else
        {
            Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
        }
        FailQueued(Failure);
        PendingWrite_.clear();
    }

    auto H2Carrier::DiscardCredit(const std::size_t Bytes)
        -> void
    {
        if (Bytes == 0 || CreditReturnedOnReset_ || !DiscardFunction_ || StreamId_ < 0)
            return;
        try
        {
            const auto Returned = DiscardFunction_(StreamId_, Bytes);
            if (!Returned && CloseFailure_.Succeeded())
                CloseFailure_ = Returned.error();
        }
        catch (...)
        {
            if (CloseFailure_.Succeeded())
                CloseFailure_ = Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
        }
    }

    auto H2Carrier::DiscardReceive()
        -> void
    {
        const auto Discarded = std::exchange(BufferedBytes_, 0U);
        Rx_.clear();
        std::vector<std::vector<std::byte>>{}.swap(SpareRxPool_);
        ReadOffset_ = 0;
        DiscardCredit(Discarded);
    }

    auto H2Carrier::DrainRxInto(std::span<std::byte> Buffer) noexcept
        -> std::size_t
    {
        constexpr std::size_t MaxRetainedChunkBytes = 64U * 1024U;
        constexpr std::size_t MaxSpareChunks = 4U;
        std::size_t Count = 0U;
        while (!Rx_.empty() && Count < Buffer.size())
        {
            auto& Front = Rx_.front();
            const auto Remaining = Front.size() - ReadOffset_;
            const auto Part = (std::min)(Buffer.size() - Count, Remaining);
            std::memcpy(Buffer.data() + Count, Front.data() + ReadOffset_, Part);
            Count += Part;
            ReadOffset_ += Part;
            if (ReadOffset_ == Front.size())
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
                ReadOffset_ = 0U;
            }
        }
        BufferedBytes_ -= Count;
        return Count;
    }

    auto H2Carrier::ReturnReadCreditSync(const std::size_t Bytes) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Bytes == 0U || CreditReturnedOnReset_ || !DiscardFunction_ || StreamId_ < 0)
            return {};
        try
        {
            return DiscardFunction_(StreamId_, Bytes);
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto H2Carrier::TryReadPartialSync(std::span<std::byte> Buffer) noexcept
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
                return Prism::IoResult{0U, Prism::Fault::FromNative(make_error_code(Prism::Error::UnexpectedEof))};
            }
            return std::nullopt;
        }
        if (ConsumeFunction_ && !DiscardFunction_ && !CreditReturnedOnReset_)
            return std::nullopt;
        const auto Count = DrainRxInto(Buffer);
        if (DiscardFunction_ && !CreditReturnedOnReset_)
        {
            const auto Credit = ReturnReadCreditSync(Count);
            if (!Credit)
                NotifyReadTerminal(Credit.error());
        }
        return Prism::IoResult{Count, {}};
    }

    auto H2Carrier::ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        if (Buffer.empty())
            co_return 0;
        if (TerminalError_ && !DrainTerminal_)
        {
            Error = TerminalError_;
            co_return 0;
        }
        while (Rx_.empty())
        {
            if (TerminalError_)
            {
                Error = TerminalError_;
                co_return 0;
            }
            if (Closed_ && !DrainTerminal_)
            {
                Error = std::make_error_code(std::errc::not_connected);
                co_return 0;
            }
            if (Eof_ || EofPending_)
            {
                EofPending_ = false;
                Eof_ = true;
                Error = make_error_code(Prism::Error::UnexpectedEof);
                co_return 0;
            }
            Notify_.reset();
            boost::system::error_code ChannelError;
            co_await Notify_.async_receive(Net::redirect_error(Net::use_awaitable, ChannelError));
            if (ChannelError)
            {
                if (TerminalError_)
                {
                    Error = TerminalError_;
                    co_return 0;
                }
                Error = std::make_error_code(std::errc::not_connected);
                co_return 0;
            }
            if (TerminalError_ && !DrainTerminal_)
            {
                Error = TerminalError_;
                co_return 0;
            }
        }
        // 一旦复制前缀，消费信用与结果交付不能被取消拆开。
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Count = DrainRxInto(Buffer);
        if (!CreditReturnedOnReset_)
        {
            if (DiscardFunction_)
            {
                const auto Credit = ReturnReadCreditSync(Count);
                if (!Credit)
                    NotifyReadTerminal(Credit.error());
            }
            else if (ConsumeFunction_)
            {
                const auto Credit = co_await ConsumeFunction_(StreamId_, Count);
                if (!Credit)
                    NotifyReadTerminal(Credit.error());
            }
        }
        co_return Count;
    }

    auto H2Carrier::WritePartial(std::span<const std::byte> Buffer)
        -> Net::awaitable<WriteResult>
    {
        if (Buffer.empty())
        {
            co_return WriteResult{};
        }
        if (Closed_ || Finished_ || !WriteFunction_)
        {
            Prism::Fault::Failure Failure;
            if (WriteFailure_.Failed())
            {
                Failure = WriteFailure_;
            }
            else
            {
                Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
            }
            co_return WriteResult{0, Failure};
        }
        if (StreamId_ < 0)
        {
            PendingWrite_.insert(PendingWrite_.end(), Buffer.begin(), Buffer.end());
            co_return WriteResult{Buffer.size(), {}};
        }
        // 写路径空闲时直连 WriteFunction_ 零拷贝借用写入，省去每写队列副本、通道和 WriteLoop 重起开销。
        if (!WriterRunning_ && WriteQueue_.empty())
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            WriterRunning_ = true;
            struct DirectWriterRelease final
            {
                H2Carrier* Owner;

                ~DirectWriterRelease() noexcept
                {
                    Owner->WriterRunning_ = false;
                    if (!Owner->Closed_ && !Owner->WriteQueue_.empty())
                    {
                        try
                        {
                            Owner->StartWriter();
                        }
                        catch (...)
                        {
                            Owner->NotifyOutputFailure(
                                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                            Owner->CloseCarrier();
                        }
                    }
                }
            } Guard{this};

            WriteResult Result;
            try
            {
                const auto Written = co_await WriteFunction_(StreamId_, Buffer);
                if (!Written)
                    Result.Failure = Written.error();
                else
                    Result.Bytes = Buffer.size();
            }
            catch (...)
            {
                Result.Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            }
            if (Result.Failure.Failed())
            {
                NotifyOutputFailure(Result.Failure);
                CloseCarrier();
            }
            co_return Result;
        }
        auto Request = std::make_shared<WriteRequest>(WriteRequestOptions{Executor_, StreamId_, Buffer});
        WriteQueue_.push_back(Request);
        StartWriter();
        boost::system::error_code WaitError;
        auto Receive = Request->Done->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        auto Result = co_await std::move(Receive);
        if (WaitError)
        {
            co_return WriteResult{Result.Bytes,
                Prism::Fault::FromNative(static_cast<std::error_code>(WaitError))};
        }
        co_return Result;
    }

    auto H2Carrier::ShutdownPartial()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Closed_ || Finished_ || StreamId_ < 0 || !FinishFunction_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        auto Result = co_await Finish();
        if (!Result)
        {
            CloseLocal();
            co_return std::unexpected(Result.error());
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    void H2Carrier::QueuePendingWrite(std::vector<std::byte> Data)
    {
        if (Data.empty() || Closed_ || !WriteFunction_)
        {
            return;
        }
        auto Request = std::make_shared<WriteRequest>(WriteRequestOptions{Executor_, StreamId_, Data});
        Request->Done.reset();
        WriteQueue_.push_back(std::move(Request));
        StartWriter();
    }

    void H2Carrier::StartWriter()
    {
        if (WriterRunning_ || Closed_ || WriteQueue_.empty())
        {
            return;
        }
        auto Reservation = AcquireIoSequence();
        if (!Reservation)
        {
            NotifyOutputFailure(Reservation.error());
            return;
        }
        try
        {
            auto Ticket = std::make_shared<IoSequence>(std::move(*Reservation));
            auto Self = Owner();
            WriterRunning_ = true;
            Net::co_spawn(
                Executor_, [Self]() -> Net::awaitable<void> { co_await Self->WriteLoop(); },
                [Self, Ticket](std::exception_ptr Exception)
                {
                    (void)Ticket;
                    Self->CompleteWriter(std::move(Exception));
                });
        }
        catch (...)
        {
            WriterRunning_ = false;
            NotifyOutputFailure(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto H2Carrier::FailQueued(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        while (!WriteQueue_.empty())
        {
            auto Request = std::move(WriteQueue_.front());
            WriteQueue_.pop_front();
            if (Request->Done)
                (void)Request->Done->try_send(boost::system::error_code{}, WriteResult{0, Failure});
        }
    }

    auto H2Carrier::CompleteWriter(std::exception_ptr Exception) noexcept
        -> void
    {
        if (Exception)
        {
            Prism::Fault::Failure Failure;
            if (WriteFailure_.Failed())
            {
                Failure = WriteFailure_;
            }
            else
            {
                Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception));
            }
            if (ActiveWrite_ && ActiveWrite_->Done)
                (void)ActiveWrite_->Done->try_send(boost::system::error_code{}, WriteResult{0, Failure});
            ActiveWrite_.reset();
            NotifyOutputFailure(Failure);
            CloseCarrier();
        }
        WriterRunning_ = false;
        // 旧协程退栈到此回调之间可能有新请求入队，必须把所有权交给新 writer。
        if (!Closed_ && !WriteQueue_.empty())
        {
            try
            {
                StartWriter();
            }
            catch (...)
            {
                NotifyOutputFailure(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                CloseCarrier();
            }
        }
    }

    auto H2Carrier::WriteLoop()
        -> Net::awaitable<void>
    {
        while (!WriteQueue_.empty())
        {
            auto Request = std::move(WriteQueue_.front());
            WriteQueue_.pop_front();
            ActiveWrite_ = Request;
            WriteResult Result;
            bool MissingFunction = false;
            if (Request->EndStream)
            {
                MissingFunction = !FinishFunction_;
            }
            else
            {
                MissingFunction = !WriteFunction_;
            }
            if (Closed_ || MissingFunction)
                Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
            else if (Request->EndStream)
            {
                const auto Finished = co_await FinishFunction_(Request->StreamId);
                if (!Finished)
                    Result.Failure = Finished.error();
            }
            else
            {
                const auto Written = co_await WriteFunction_(Request->StreamId, Request->Data);
                if (!Written)
                    Result.Failure = Written.error();
                else
                    Result.Bytes = Request->Data.size();
            }
            const auto Failed = Result.Failure.Failed();
            if (Request->Done)
            {
                (void)Request->Done->try_send(boost::system::error_code{}, Result);
            }
            ActiveWrite_.reset();
            if (Failed)
            {
                NotifyOutputFailure(Result.Failure);
                CloseCarrier();
                break;
            }
        }
        co_return;
    }
} // namespace Prism::Trusttunnel::Detail
