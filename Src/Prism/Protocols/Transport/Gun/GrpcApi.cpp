/**
 * @file GrpcApi.cpp
 * @brief Gun gRPC endpoint metadata 与 stream accept 的编译单元。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Factory.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/Gun.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Gun::Grpc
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

        /** @brief 复用已有 strand；只有裸 executor 才建立新的串行域。 */
        [[nodiscard]] inline auto SerialStreamExecutor(Net::any_io_executor Executor)
            -> Net::any_io_executor
        {
            if (Executor.target<Net::strand<Net::any_io_executor>>())
                return Executor;
            return Net::make_strand(std::move(Executor));
        }
    } // namespace

    auto MakeRequestHeaders(const std::string_view Path, const std::string_view Authority)
        -> H2::HeaderList
    {
        return {{":method", "POST"}, {":scheme", "http"}, {":path", std::string(Path)},
            {":authority", std::string(Authority)}, {"content-type", "application/grpc"}, {"te", "trailers"}};
    }

    auto ParseRequestHeaders(const H2::HeaderList& Headers)
        -> std::optional<RequestHeaders>
    {
        RequestHeaders Result;
        bool MethodOk = false;
        bool SchemeOk = false;
        for (const auto& Header : Headers)
        {
            if (Header.Name == ":method")
            {
                MethodOk = Header.Value == "POST";
            }
            else if (Header.Name == ":scheme")
            {
                SchemeOk = Header.Value == "http" || Header.Value == "https";
            }
            else if (Header.Name == ":path")
            {
                Result.Path = Header.Value;
            }
            else if (Header.Name == ":authority")
            {
                Result.Authority = Header.Value;
            }
            else if (Header.Name == "content-type")
            {
                Result.ContentType = Header.Value;
            }
            else if (Header.Name == "te")
            {
                Result.Te = Header.Value;
            }
        }
        if (!MethodOk || !SchemeOk || Result.Path.empty() || Result.Authority.empty() ||
            !std::string_view(Result.ContentType).starts_with("application/grpc") ||
            (!Result.Te.empty() && Result.Te != "trailers"))
        {
            return std::nullopt;
        }
        return Result;
    }

    auto MakeResponseHeaders()
        -> H2::HeaderList
    {
        return {{":status", "200"}, {"content-type", "application/grpc"}, {"grpc-encoding", "identity"},
            {"grpc-accept-encoding", "identity"}};
    }

    auto MakeResponseTrailers(const std::uint32_t Status)
        -> H2::HeaderList
    {
        return {{"grpc-status", std::to_string(Status)}, {"grpc-message", {}}};
    }

} // namespace Prism::Gun::Grpc

namespace Prism::Gun::Grpc::Detail
{
    namespace
    {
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
    } // namespace

    auto ProcessGrpcReadCompletion(Prism::Http2::Session& Session, const GrpcReadCompletion& Completion)
        -> GrpcReadStep
    {
        const auto& Read = Completion.Result;
        if (Read.Bytes > Completion.Buffer.size())
        {
            return {true, Prism::Fault::Failure{Prism::Fault::Code::IoError}};
        }

        Prism::Fault::Failure ProcessingFailure;
        if (Read.Bytes != 0U)
        {
            std::error_code Error;
            if (!Session.Feed(Completion.Buffer.first(Read.Bytes), Error) || Error)
            {
                if (Error)
                {
                    ProcessingFailure = Prism::Fault::FromNative(Error);
                }
                else
                {
                    ProcessingFailure = {Prism::Fault::Code::ProtocolError};
                }
            }
        }
        if (ProcessingFailure.Failed())
        {
            return {true, ProcessingFailure};
        }
        if (Read.Failure.Failed())
        {
            return {true, Read.Failure, true};
        }
        if (Read.Bytes == 0U)
        {
            return {true, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
        }
        return {};
    }

    GrpcAction::State::State(boost::asio::any_io_executor Executor, GrpcStreamActivityLayers Layers)
        : Storage(Prism::Executor::IoContextOwner::Storage(Executor)),
          // 传入 executor 已是 GrpcPipe 的 strand；此处再 make_strand 会因
          // any_io_executor 类型擦除生成第二个串行壳，既不增加真实串行保障，
          // 又破坏 Activity()->Executor() == 传输 executor 的 TransportDomain 不变量。
          Reclaimer(Prism::Executor::ExecutorReaper::Create(std::move(Executor))), Drivers(Reclaimer),
          Executor(Reclaimer->Executor()), Front(std::move(Layers.Front)), Child(std::move(Layers.Child)),
          Receipt(std::move(Layers.Receipt))
    {
    }

    GrpcAction::GrpcAction(boost::asio::any_io_executor Executor, GrpcStreamActivityLayers Layers)
        : State_(std::make_shared<State>(std::move(Executor), std::move(Layers)))
    {
    }

    auto GrpcAction::StartDriver() noexcept
        -> bool
    {
        return State_->Drivers.Enter();
    }

    auto GrpcAction::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed())
            (void)State_->Failure.TrySet(Failure);
    }

    auto GrpcAction::CompleteDriver(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed())
            (void)State_->Failure.TrySet(Failure);
        State_->Drivers.Leave();
    }

    auto GrpcAction::Seal() noexcept
        -> void
    {
        if (State_->Sealed.exchange(true, std::memory_order_acq_rel))
            return;
        State_->Drivers.Seal();
        State_->Front->Seal();
        State_->Child->Seal();
    }

    auto GrpcAction::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Result = co_await DrainState(State_);
        if (IsRetired())
        {
            State_->Storage->Collect();
        }
        else
        {
            RequestRetirement();
        }
        co_return Result;
    }

    auto GrpcAction::RequestRetirement()
        -> void
    {
        if (IsRetired() || State_->RetryScheduled.exchange(true, std::memory_order_acq_rel))
            return;
        const auto Self = shared_from_this();
        State_->Storage->Retain(Self);
        const auto Posted = State_->Reclaimer->Post(RetryCommand{Self});
        if (!Posted)
        {
            State_->RetryScheduled.store(false, std::memory_order_release);
            RecordFailure(Posted.error());
            State_->Storage->Retain(Self);
        }
    }

    auto GrpcAction::RetryCompletion::operator()(std::exception_ptr Exception,
        std::expected<void, Prism::Fault::Failure> Result) const noexcept
        -> void
    {
        Owner->State_->RetryScheduled.store(false, std::memory_order_release);
        if (Exception)
        {
            Owner->RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception)));
            Owner->State_->Storage->Retain(Owner);
        }
        else if (!Result)
        {
            Owner->State_->Storage->Retain(Owner);
        }
        else
        {
            Owner->State_->Storage->Collect();
        }
    }

    auto GrpcAction::RetryOnExecutor()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Result = co_await Drain();
        if (IsRetired())
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (!Result)
            co_return std::unexpected(Result.error());
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
    }

    auto GrpcAction::StartRetry() noexcept
        -> void
    {
        if (IsRetired())
        {
            State_->RetryScheduled.store(false, std::memory_order_release);
            return;
        }
        const auto Self = shared_from_this();
        try
        {
            boost::asio::co_spawn(State_->Reclaimer->Executor(), RetryOnExecutor(), RetryCompletion{Self});
        }
        catch (...)
        {
            State_->RetryScheduled.store(false, std::memory_order_release);
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            State_->Storage->Retain(Self);
        }
    }

    auto GrpcAction::DrainState(std::shared_ptr<State> Value)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
        const auto CloseDispatch = co_await Value->Receipt->AwaitCloseDispatch();
        if (!CloseDispatch)
            (void)Value->Failure.TrySet(CloseDispatch.error());
        // Drain 本身也封止该 owner；不能只封止三个子对象，否则 IsRetired 永远为 false。
        Value->Sealed.store(true, std::memory_order_release);
        Value->Drivers.Seal();
        Value->Front->Seal();
        Value->Child->Seal();

        const auto Driver = co_await Value->Drivers.Drain();
        if (!Driver)
            (void)Value->Failure.TrySet(Driver.error());
        const auto Child = co_await Value->Child->Drain();
        if (!Child)
            (void)Value->Failure.TrySet(Child.error());

        if (!Value->Child->IsRetired() || Value->Drivers.Active() != 0 || Value->Drivers.IsBlocked())
        {
            auto Failure = Value->Failure.Load();
            if (Failure.Succeeded())
                Failure = {Prism::Fault::Code::Blocked};
            co_return std::unexpected(Failure);
        }

        Value->Receipt->ConfirmExternalClose();
        const auto Front = co_await Value->Front->Drain();
        if (!Front)
            (void)Value->Failure.TrySet(Front.error());
        if (!Value->Front->IsRetired())
        {
            auto Failure = Value->Failure.Load();
            if (Failure.Succeeded())
                Failure = {Prism::Fault::Code::Blocked};
            co_return std::unexpected(Failure);
        }

        const auto Failure = Value->Failure.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Gun::Grpc::Detail

namespace Prism::Gun::Grpc::Detail
{
    auto GrpcAction::RetryCommand::operator()() noexcept
        -> void
    {
        Owner->StartRetry();
    }

    auto GrpcDriver::StartRead(const std::shared_ptr<GrpcPipe>& Owner)
        -> void
    {
        if (!Owner->Activity_->StartDriver())
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            Owner->RecordFailure(Failure);
            Owner->SignalReady(Failure);
            return;
        }
        try
        {
            Net::co_spawn(Owner->Executor(), Owner->ReadLoop(),
                [Owner](std::exception_ptr Exception) { Complete(Owner, std::move(Exception), true); });
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            Owner->RecordFailure(Failure);
            Owner->SignalReady(Failure);
            Owner->Activity_->CompleteDriver(Failure);
        }
    }

    auto GrpcDriver::StartWrite(const std::shared_ptr<GrpcPipe>& Owner)
        -> void
    {
        if (!Owner->Activity_->StartDriver())
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            Owner->RecordFailure(Failure);
            Owner->SignalReady(Failure);
            return;
        }
        try
        {
            Net::co_spawn(Owner->Executor(), Owner->WriteLoop(),
                [Owner](std::exception_ptr Exception) { Complete(Owner, std::move(Exception), false); });
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            Owner->RecordFailure(Failure);
            Owner->SignalReady(Failure);
            Owner->Activity_->CompleteDriver(Failure);
        }
    }

    auto GrpcDriver::Complete(const std::shared_ptr<GrpcPipe>& Owner, std::exception_ptr Exception,
        const bool ReadDriver) noexcept
        -> void
    {
        if (Exception)
        {
            const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception));
            Owner->RecordFailure(Failure);
            Owner->SignalReady(Failure);
            if (ReadDriver && Owner->ReadyOk_ && !Owner->Closed_)
            {
                if (Owner->ProcessingFailure_.Succeeded())
                    Owner->ProcessingFailure_ = Failure;
                if (!Owner->ReadTerminal_)
                    Owner->ReadTerminal_ = Failure;
                if (Owner->Wire_)
                    Owner->Wire_->NotifyInputClosed(Failure);
                (void)Owner->RxNotify_.try_send(boost::system::error_code{});
                try
                {
                    Owner->StopWritesForReadFailure();
                    Owner->RecordControlFailure(Owner->Lower_->Close());
                }
                catch (...)
                {
                    Owner->RecordFailure(
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                }
            }
        }
        Owner->Activity_->CompleteDriver(Owner->Activity_->Failure());
    }

    auto GrpcFactory::Accept(Prism::SharedIoTransport Lower, Config ConfigValue)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        if (!Lower)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Lower);
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        auto Admission = std::move(*Prepared);
        auto Endpoint = co_await Prism::Transport::Takeover::Select(Lower);
        if (!Endpoint)
            co_return std::unexpected(co_await Admission.Retire(Endpoint.error()));
        std::shared_ptr<GrpcPipe> Self;
        std::exception_ptr ConstructionFailure;
        try
        {
            Self =
                std::shared_ptr<GrpcPipe>(new GrpcPipe(Lower, std::move(ConfigValue), std::move(*Endpoint)));
        }
        catch (...)
        {
            ConstructionFailure = std::current_exception();
        }
        if (ConstructionFailure)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::move(ConstructionFailure));
            co_return std::unexpected(co_await Admission.Retire(Failure));
        }

        Prism::SharedIoTransport Owner = Self;
        const auto Tracked = Admission.Track(Owner);
        if (!Tracked)
        {
            co_return std::unexpected(co_await Admission.Retire(Tracked.error()));
        }

        GrpcDriver::StartRead(Self);
        GrpcDriver::StartWrite(Self);
        if (Self->ReadySignaled_ &&
            (!Self->ReadyOk_ || Self->Closed_ ||
                ((Self->ResetReceived_ || Self->WriterFailed_ || Self->ProcessingFailure_.Failed()) &&
                    Self->RxQueue_.empty())))
        {
            Prism::Fault::Failure StartFailure;
            if (Self->ProcessingFailure_.Failed())
            {
                StartFailure = Self->ProcessingFailure_;
            }
            else
            {
                StartFailure = Self->Activity_->Failure();
            }
            if (!StartFailure.Failed())
                StartFailure = {Prism::Fault::Code::ProtocolError};
            co_return std::unexpected(co_await Self->RetireFailure(std::move(Admission), StartFailure));
        }

        boost::system::error_code Error;
        co_await Self->Ready_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error || !Self->ReadyOk_ || Self->Closed_ ||
            ((Self->ResetReceived_ || Self->WriterFailed_ || Self->ProcessingFailure_.Failed()) &&
                Self->RxQueue_.empty()))
        {
            Prism::Fault::Failure Failure;
            if (Self->ProcessingFailure_.Failed())
            {
                Failure = Self->ProcessingFailure_;
            }
            else
            {
                Failure = Self->Activity_->Failure();
            }
            if (!Failure.Failed())
            {
                if (Error)
                {
                    Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                }
                else
                {
                    Failure = {Prism::Fault::Code::ProtocolError};
                }
            }
            co_return std::unexpected(co_await Self->RetireFailure(std::move(Admission), Failure));
        }

        Admission.Release();
        co_return std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>(std::move(Self));
    }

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
        Initiate<ReadWork>(
            GrpcRead{std::static_pointer_cast<GrpcPipe>(IoTransport::shared_from_this()), Buffer},
            std::move(Handler));
    }

    auto GrpcPipe::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        Initiate<WriteWork>(
            GrpcWrite{std::static_pointer_cast<GrpcPipe>(IoTransport::shared_from_this()), Buffer},
            std::move(Handler));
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
        const bool Decoded = Decoder_.Feed(Data, Messages);
        for (auto& Message : Messages)
        {
            if (auto TunMessage = DecodeTunMessage(Message))
            {
                TunEnvelope_ = true;
                RxQueue_.push_back(std::move(*TunMessage));
            }
            else
            {
                RxQueue_.push_back(std::move(Message));
            }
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
        Session_->SendSettings();
        // SETTINGS 经优先控制通道立即移交泵：不等待物理写，读驱动绝不因 wire 背压挂起。
        const auto SettingsFlushed = co_await Wire_->FlushControl();
        if (!SettingsFlushed)
        {
            SignalReady(SettingsFlushed.error());
            co_return;
        }
        std::array<std::byte, 16384> Buffer{};
        while (!Closed_ && Lower_->IsOpen())
        {
            ReadInFlight_ = true;
            Prism::IoResult Part;
            if (auto* Plane = ReadablePlane(Wire_))
                Part = co_await Plane->ReadSome(Buffer);
            else
                Part.Failure = {Prism::Fault::Code::IoError};
            ReadInFlight_ = false;
            const bool HadReadTerminal = ReadTerminal_.has_value();
            const auto Step = ProcessGrpcReadCompletion(*Session_,
                GrpcReadCompletion{std::span<const std::byte>(Buffer), Part});
            if (Closed_)
            {
                co_return;
            }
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
            {
                // RST 已关闭下层，外层仍须交付已接纳数据和粘滞终态。
                co_return;
            }
            const bool CancelRequested = std::exchange(CancelPendingRead_, false);
            if (CancelRequested &&
                (Step.Failure.Code == Prism::Fault::Code::Canceled ||
                    Step.Failure.Native == std::errc::operation_canceled))
            {
                continue;
            }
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
                const auto Flushed = co_await Wire_->FlushControl();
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

namespace Prism::Gun
{
    auto Connect(ConnectRequest Request)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Request.Upstream);
        if (!Prepared)
            co_return std::unexpected(Prepared.error());
        auto Admission = std::move(*Prepared);

        std::exception_ptr Fatal;
        try
        {
            auto Connection =
                std::make_shared<Conn<>>(std::move(Request.Upstream), std::move(Request.Configuration));
            auto Tracked = Admission.Track(std::static_pointer_cast<Prism::IoTransport>(Connection));
            if (!Tracked)
                co_return std::unexpected(co_await Admission.Retire(Tracked.error()));

            const auto Handshake = co_await Connection->WriteHandshake(Request.Host);
            if (!Handshake)
                co_return std::unexpected(co_await Admission.Retire(Handshake.error()));
            Admission.Release();
            co_return SharedConn(std::move(Connection));
        }
        catch (const std::bad_alloc&)
        {
            Fatal = std::current_exception();
        }
        co_return std::unexpected(
            co_await Admission.Retire(Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Fatal))));
    }

    auto Accept(SharedIoTransport Upstream, Config Configuration)
        -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>
    {
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Upstream);
        if (!Prepared)
            co_return std::unexpected(Prepared.error());
        auto Admission = std::move(*Prepared);

        std::exception_ptr Fatal;
        try
        {
            auto Connection = std::make_shared<Conn<>>(std::move(Upstream), std::move(Configuration));
            auto Tracked = Admission.Track(std::static_pointer_cast<Prism::IoTransport>(Connection));
            if (!Tracked)
                co_return std::unexpected(co_await Admission.Retire(Tracked.error()));

            std::string Host;
            const auto Handshake = co_await Connection->ReadHandshake(Host);
            if (!Handshake)
                co_return std::unexpected(co_await Admission.Retire(Handshake.error()));
            Admission.Release();
            co_return AcceptResult{std::move(Host), SharedConn(std::move(Connection))};
        }
        catch (const std::bad_alloc&)
        {
            Fatal = std::current_exception();
        }
        co_return std::unexpected(
            co_await Admission.Retire(Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Fatal))));
    }

    namespace Grpc
    {
        auto GrpcStream::Accept(Prism::SharedIoTransport Lower, Config ConfigValue)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            co_return co_await Detail::GrpcFactory::Accept(std::move(Lower), std::move(ConfigValue));
        }
    } // namespace Grpc
} // namespace Prism::Gun
