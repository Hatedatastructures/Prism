/**
 * @file GrpcApi.cpp
 * @brief Gun gRPC 请求头解析、动作排空、驱动启动与接入工厂实现。
 */
#include <Prism/Protocols/Gun/GrpcApi.hpp>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Protocols/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Gun/Detail/Factory.hpp>
#include <Prism/Protocols/Gun/Gun.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Gun::Grpc
{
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
} // namespace Prism::Gun::Grpc::Detail

namespace Prism::Gun
{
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
