/**
 * @file GrpcPipe.cpp
 * @brief Gun gRPC 管道生命周期、半关闭、取消与读取入口实现。
 */
#include <Prism/Protocols/Gun/Detail/Pipe.hpp>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Gun/GrpcApi.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Gun::Grpc::Detail
{
    namespace
    {
        /** @brief 复用已有 strand；只有裸 executor 才建立新的串行域。 */
        [[nodiscard]] inline auto SerialStreamExecutor(Net::any_io_executor Executor)
            -> Net::any_io_executor
        {
            return Prism::Executor::MakeStrand(std::move(Executor));
        }

        /**
         * @brief 选择写关闭回调的失败原因。
         * @param Exception 协程异常；存在时移交给异常转换。
         * @param Result 协程返回的写入结果。
         * @return 有异常时返回转换结果；否则返回写入失败或成功值。
         */
        [[nodiscard]] auto ShutdownOutcomeFailure(std::exception_ptr& Exception,
            const Prism::Http2::Detail::WirePump::WriteResult& Result)
            -> Prism::Fault::Failure
        {
            if (Exception)
            {
                return Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception));
            }
            if (!Result)
            {
                return Result.error();
            }
            return {};
        }
    } // namespace

    GrpcPipe::GrpcPipe(Prism::SharedIoTransport Lower, Config ConfigValue,
        std::shared_ptr<Prism::Transport::ByteStream> Endpoint)
        : Prism::IoTransport(SerialStreamExecutor(Lower->Executor())), Lower_(std::move(Lower)),
          Config_(std::move(ConfigValue)),
          Session_(std::make_shared<H2::Session>(Prism::IoTransport::Executor(), true)),
          Ready_(Prism::IoTransport::Executor(), 1), RxNotify_(Prism::IoTransport::Executor(), 1),
          Decoder_(Config_.MaxMessageBytes)
    {
        Activity_ = std::make_shared<GrpcAction>(Prism::IoTransport::Executor(),
            GrpcStreamActivityLayers{Prism::IoTransport::Activity(), Lower_->Activity(), CloseReceipt()});
        CloseNotify_ = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            Prism::IoTransport::Executor(), 1);
        // wire 读写使用构造前选定的唯一数据面。
        Wire_ = std::make_shared<Prism::Http2::Detail::WirePump>(std::move(Endpoint), Session_,
            [this](const Prism::Fault::Failure Failure) { HandleWireFailure(Failure); });
        Session_->OnHeaders = [this](const std::int32_t StreamId, const H2::HeaderList& Headers,
                                  const bool EndStream) { HandleHeaders(StreamId, Headers, EndStream); };
        Session_->OnData = [this](const std::int32_t StreamId, const std::span<const std::byte> Data)
        { HandleData(StreamId, Data); };
        Session_->OnStreamClose = [this](const H2::StreamReceiveClosure& Closure)
        { HandleStreamClose(Closure); };
    }

    auto GrpcPipe::HandleWireFailure(const Prism::Fault::Failure Failure)
        -> void
    {
        WriterFailed_ = true;
        WriterFailure_ = Failure;
        RecordFailure(Failure);
        SignalReady(Failure);
        (void)RxNotify_.try_send(boost::system::error_code{});
        if (ReadTerminal_)
            RecordControlFailure(Lower_->Close());
        else
            RecordControlFailure(Close());
    }

    auto GrpcPipe::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        auto Owner = std::static_pointer_cast<GrpcPipe>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), ReadPartialResult(Buffer),
            IoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto GrpcPipe::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        auto Owner = std::static_pointer_cast<GrpcPipe>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), WritePartialResult(Buffer),
            IoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto GrpcPipe::StartWriteShutdown(Completion Handler)
        -> void
    {
        Prism::Fault::Failure Failure;
        if (ProcessingFailure_.Failed())
        {
            Failure = Activity_->Failure();
            if (!Failure.Failed())
                Failure = ProcessingFailure_;
        }
        else if (ShutdownFinished_)
            Failure = ShutdownFailure_;
        else if (Closed_)
        {
            Failure = Activity_->Failure();
            if (Failure.Succeeded())
                Failure = {Prism::Fault::Code::Canceled};
        }
        else if (ResetReceived_)
            Failure = Activity_->Failure();
        else if (ReadTerminal_ && ReadTerminal_->Code != Prism::Fault::Code::Eof)
            Failure = *ReadTerminal_;
        else if (WriterFailed_)
            Failure = WriterFailure_;
        else if (StreamId_ <= 0)
            Failure = {Prism::Fault::Code::ProtocolError};
        if (Failure.Failed() || ShutdownFinished_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Failure});
            return;
        }
        try
        {
            ShutdownWaiters_.push_back(std::move(Handler));
        }
        catch (...)
        {
            Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Failure});
            return;
        }
        if (LocalEnded_)
            return;
        LocalEnded_ = true;
        try
        {
            auto Self = std::static_pointer_cast<GrpcPipe>(IoTransport::shared_from_this());
            Net::co_spawn(Executor(), Wire_->FinishHeaders(StreamId_, MakeResponseTrailers(0)),
                [Self](std::exception_ptr Exception, Prism::Http2::Detail::WirePump::WriteResult Result)
                { Self->CompleteWriteShutdown(ShutdownOutcomeFailure(Exception, Result)); });
        }
        catch (...)
        {
            CompleteWriteShutdown(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto GrpcPipe::CompleteWriteShutdown(Prism::Fault::Failure Failure)
        -> void
    {
        if (ShutdownFinished_)
            return;
        const bool HasReadFailure = Failure.Failed() && ProcessingFailure_.Failed();
        if (HasReadFailure)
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
        ShutdownFinished_ = true;
        ShutdownFailure_ = Failure;
        if (Failure.Failed())
            RecordFailure(Failure);
        while (!ShutdownWaiters_.empty())
        {
            auto Handler = std::move(ShutdownWaiters_.front());
            ShutdownWaiters_.pop_front();
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Failure});
        }
    }

    auto GrpcPipe::OnClose()
        -> ControlResult
    {
        if (Closed_)
        {
            return {};
        }
        Closed_ = true;
        auto PendingFailure = Activity_->Failure();
        if (PendingFailure.Succeeded())
        {
            PendingFailure = {Prism::Fault::Code::Canceled};
        }
        // 下层 Close 仍要取得自己的控制预约；先封止 child 会把该预约拒绝，
        // 并让下层挂起读无法完成。
        const auto Result = Lower_->Close();
        if (!Result)
        {
            RecordFailure(Result.error());
        }
        // wire 泵封止新写入；写驱动被唤醒后等待泵退休。
        if (Wire_)
            Wire_->Close();
        if (CloseNotify_)
            (void)CloseNotify_->try_send(boost::system::error_code{});
        Activity_->Seal();
        Ready_.close();
        RxNotify_.close();
        return Result;
    }

    auto GrpcPipe::OnCancel()
        -> ControlResult
    {
        if (ReadInFlight_)
        {
            CancelPendingRead_ = true;
        }
        auto ExpectedReadState = PublicReadState::Active;
        (void)PublicReadState_.compare_exchange_strong(ExpectedReadState, PublicReadState::Canceled,
            std::memory_order_acq_rel, std::memory_order_acquire);
        if (Wire_ && Wire_->CancelPending())
        {
            WriterFailed_ = true;
            WriterFailure_ = {Prism::Fault::Code::Canceled};
            RecordFailure(WriterFailure_);
        }
        const auto Result = Lower_->Cancel();
        if (!Result)
        {
            RecordFailure(Result.error());
        }
        (void)RxNotify_.try_send(boost::system::error_code{});
        return Result;
    }

    auto GrpcPipe::SignalReady(Prism::Fault::Failure Failure)
        -> void
    {
        if (Failure.Failed())
        {
            RecordFailure(Failure);
        }
        if (ReadySignaled_)
        {
            return;
        }
        ReadyOk_ = Failure.Succeeded();
        ReadySignaled_ = true;
        (void)Ready_.try_send(boost::system::error_code{});
    }

    auto GrpcPipe::RetireFailure(Prism::Contract::InboundAdmission Admission, Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        RecordFailure(Cause);
        const auto Canceled = Cancel();
        if (!Canceled)
            RecordFailure(Canceled.error());
        const auto Closed = Close();
        if (!Closed)
            RecordFailure(Closed.error());
        const auto Drained = co_await Activity_->Drain();
        if (!Drained)
            RecordFailure(Drained.error());
        co_return co_await Admission.Retire(Activity_->Failure());
    }

    auto GrpcPipe::ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        auto ExpectedReadState = PublicReadState::Idle;
        if (!PublicReadState_.compare_exchange_strong(ExpectedReadState, PublicReadState::Active,
                std::memory_order_acq_rel, std::memory_order_acquire))
        {
            Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            co_return 0;
        }
        co_await Net::dispatch(Executor(), Net::use_awaitable);
        while (!Closed_ && !RemoteEnded_ && !ReadTerminal_ && RxQueue_.empty())
        {
            if (PublicReadState_.load(std::memory_order_acquire) == PublicReadState::Canceled)
            {
                if (RxQueue_.empty() && !ReadTerminal_)
                {
                    PublicReadState_.store(PublicReadState::Idle, std::memory_order_release);
                    Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                    co_return 0;
                }
                break;
            }
            RxNotify_.reset();
            if (PublicReadState_.load(std::memory_order_acquire) == PublicReadState::Canceled)
            {
                if (RxQueue_.empty() && !ReadTerminal_)
                {
                    PublicReadState_.store(PublicReadState::Idle, std::memory_order_release);
                    Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                    co_return 0;
                }
                break;
            }
            boost::system::error_code NotifyError;
            co_await RxNotify_.async_receive(Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError && Closed_)
            {
                const auto ReadState =
                    PublicReadState_.exchange(PublicReadState::Idle, std::memory_order_acq_rel);
                if (ReadState == PublicReadState::Canceled)
                {
                    Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                co_return 0;
            }
        }
        if (RxQueue_.empty())
        {
            if (ReadTerminal_)
            {
                (void)PublicReadState_.exchange(PublicReadState::Idle, std::memory_order_acq_rel);
                Error = Prism::Fault::ToNative(*ReadTerminal_);
                co_return 0;
            }
            const auto Failure = Activity_->Failure();
            if (Failure.Failed())
            {
                (void)PublicReadState_.exchange(PublicReadState::Idle, std::memory_order_acq_rel);
                Error = Prism::Fault::ToNative(Failure);
                co_return 0;
            }
            const auto ReadState =
                PublicReadState_.exchange(PublicReadState::Idle, std::memory_order_acq_rel);
            if (ReadState == PublicReadState::Canceled)
            {
                Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            co_return 0;
        }
        auto& Front = RxQueue_.front();
        const auto Count = (std::min)(Buffer.size(), Front.size() - RxOffset_);
        std::memcpy(Buffer.data(), Front.data() + RxOffset_, Count);
        RxOffset_ += Count;
        if (RxOffset_ == Front.size())
        {
            RxQueue_.pop_front();
            RxOffset_ = 0;
        }
        const auto ReadState = PublicReadState_.exchange(PublicReadState::Idle, std::memory_order_acq_rel);
        if (ReadState == PublicReadState::Canceled)
        {
            Error = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        co_return Count;
    }

    auto GrpcPipe::RecordFailure(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed())
        {
            // 同一首因由 accepted activity owner 统一保存。
            if (Activity_)
                Activity_->RecordFailure(Failure);
        }
    }

    auto GrpcPipe::RecordControlFailure(const Prism::IoTransport::ControlResult& Result) noexcept
        -> void
    {
        if (!Result)
            RecordFailure(Result.error());
    }
} // namespace Prism::Gun::Grpc::Detail
