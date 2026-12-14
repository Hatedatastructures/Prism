/**
 * @file Runner.cpp
 * @brief TUIC admission 认证、stream 与 datagram 运行实现。
 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/PacketSession.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/Types.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Packet.hpp>
#include <Prism/Protocols/Proxy/Tuic/Session/Session.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Tuic
{
    namespace
    {
        /**
         * @brief 投递 admission 析构及最终化通知。
         * @param Executor 目标执行器。
         * @param Value 要销毁的 admission 对象。
         * @param Finalized 可选的最终化回调。
         * @note 投递抛出异常时在当前线程执行析构。
         */
        auto FinalizeAdmission(Net::any_io_executor Executor, ConnAdmit* Value,
            std::function<void()> Finalized) noexcept
            -> void
        {
            try
            {
                Net::post(Executor,
                    [Value, Finalized = std::move(Finalized)]() mutable
                    {
                        delete Value;
                        if (Finalized)
                            Finalized();
                    });
            }
            catch (...)
            {
                delete Value;
                if (Finalized)
                    Finalized();
            }
        }
    } // namespace

    auto ConnAdmit::CloseAndDrainAuthenticationConnection(std::shared_ptr<Conn<>> Connection)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        if (!Connection)
        {
            FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        else
        {
            const auto Closed = Connection->Close();
            const auto Activity = Connection->Activity();
            if (!Activity)
            {
                if (!Closed)
                    PreserveLifecycleFailure(FirstFailure, Closed.error());
                if (!FirstFailure)
                {
                    FirstFailure =
                        std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
            }
            else
            {
                Activity->Seal();
                const auto Drained = co_await Activity->Drain();
                const auto Retired = Activity->IsRetired();
                const auto Observe = [&FirstFailure, Retired](
                                         const std::expected<void, Prism::Fault::Failure>& Result) -> void
                {
                    if (!Result && !(Retired && IsRetryableLifecycleFailure(Result.error())))
                    {
                        PreserveLifecycleFailure(FirstFailure, Result.error());
                    }
                };
                Observe(Closed);
                Observe(Drained);
                if (!Retired && FirstFailure)
                {
                    FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }
        }
        const auto AuthStreamDrained = co_await DrainTransmission(AuthStream_);
        if (!AuthStreamDrained)
        {
            PreserveLifecycleFailure(FirstFailure, AuthStreamDrained.error());
        }
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::Create(AdmissionOptions Options, AdmissionServices Services)
        -> std::expected<std::shared_ptr<ConnAdmit>, Prism::Fault::Failure>
    {
        const auto HasAuthenticator = static_cast<bool>(Options.AuthenticatorOwner);
        if (!Options.Executor || !HasAuthenticator || !Options.Credential || !Options.Credential->IsValid())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto InputEventLimit = std::vector<InputEvent>{}.max_size();
        if (InputEventLimit < MaxPendingInputs + 4U ||
            Options.MaxPendingBidiStreams > InputEventLimit - MaxPendingInputs - 4U ||
            Options.MaxPendingBidiStreams > std::vector<Prism::SharedIoTransport>{}.max_size())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::value_too_large)});
        }
        ConnAdmit* Admission = nullptr;
        try
        {
            Admission = new ConnAdmit(std::move(Options), std::move(Services));
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
        }
        auto Executor = Admission->Executor_;
        auto Finalized = std::move(Admission->Options_.OnFinalized);
        try
        {
            return std::shared_ptr<ConnAdmit>(Admission,
                [Executor = std::move(Executor), Finalized = std::move(Finalized)](ConnAdmit* Value) mutable
                { FinalizeAdmission(std::move(Executor), Value, std::move(Finalized)); });
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
        }
    }

    ConnAdmit::ConnAdmit(AdmissionOptions Options, AdmissionServices Services)
        : Executor_(Prism::Executor::MakeNewStrand(Options.Executor)), Options_(std::move(Options)),
          Services_(std::move(Services)), Fatal_(Prism::Executor::FatalState::For(Executor_)),
          Storage_(Prism::Executor::IoContextOwner::Storage(Executor_)),
          Reclaimer_(Prism::Executor::ExecutorReaper::Create(Executor_)),
          Inputs_(Prism::Executor::ExecutorReaper::Create(Executor_)),
          Children_(Prism::Executor::ExecutorReaper::Create(Executor_))
    {
        constexpr std::size_t MaxPreallocatedPendingStreams{64U};
        constexpr std::size_t MaxPreallocatedFailedInputs{256U};
        FailedInputCapacity_ =
            (std::min)(Options_.MaxPendingBidiStreams, MaxPreallocatedFailedInputs) + MaxPendingInputs + 3U;
        FailedInputs_ = std::make_unique<InputEvent[]>(FailedInputCapacity_);
        PendingStreams_.reserve((std::min)(Options_.MaxPendingBidiStreams, MaxPreallocatedPendingStreams));
    }

    ConnAdmit::~ConnAdmit() noexcept
    {
        assert(Prism::Executor::RunningInThisThread(Executor_));
        Finalizing_ = true;
        CloseOnExecutor();
        if (CloseOwnerAccepted_ && Inputs_.Active() == 0 && Children_.Active() == 0 &&
            ActiveStreams_.empty() && !ActiveDatagram_)
            ReleaseRetirement();
    }

    auto ConnAdmit::StartAuthentication()
        -> void
    {
        if (Closed_ || AuthenticationStarted_ || !AuthStream_ || !ExporterReady_)
        {
            return;
        }
        AuthenticationStarted_ = true;
        auto Self = shared_from_this();
        if (!Children_.Enter())
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            Children_.Block();
            CloseOnExecutor();
            return;
        }
        try
        {
            Net::co_spawn(Executor_, Self->Authenticate(),
                [Self](const std::exception_ptr& Error) { Self->FinishAuthentication(Error); });
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            Children_.Block();
            CloseOnExecutor();
        }
    }

    auto ConnAdmit::FinishAuthentication(std::exception_ptr Error) noexcept
        -> void
    {
        if (Error)
        {
            RecordFatal(std::move(Error));
            Children_.Block();
            CloseOnExecutor();
            return;
        }
        Children_.Leave();
        MaybeFinishClose();
    }

    auto ConnAdmit::Authenticate()
        -> Net::awaitable<void>
    {
        auto AuthenticationConnection =
            std::make_shared<Conn<>>(AuthStream_, Options_.Uuid, Options_.AuthenticatorOwner);
        ServerAuthenticationMaterial Material{.Exporter = Exporter_,
            .ExporterContext = Options_.ExporterContext,
            .Credential = Options_.Credential};
        const auto Authentication =
            co_await AuthenticationConnection->ReadAuthentication(AuthStream_, std::move(Material));
        if (Authentication.Terminal &&
            (Authentication.Status == Error::UnexpectedEof ||
                Authentication.Terminal->Code != Prism::Fault::Code::Eof))
        {
            if (!(Closed_ && IsRetryableLifecycleFailure(*Authentication.Terminal)))
                RecordFailure(*Authentication.Terminal);
        }
        const auto Status = Authentication.EffectiveStatus();
        if (Closed_)
        {
            const auto Drained = co_await CloseAndDrainAuthenticationConnection(AuthenticationConnection);
            if (!Drained && !IsRetryableLifecycleFailure(Drained.error()))
                RecordFailure(Drained.error());
            co_return;
        }
        if (Status != Error::None)
        {
            if (Status == Error::BadAuth && Authentication.CredentialRejected && Options_.OnAuthentication)
                (void)Options_.OnAuthentication(Prism::Fault::Code::AuthFailed);
            const auto Drained = co_await CloseAndDrainAuthenticationConnection(AuthenticationConnection);
            if (!Drained && !IsRetryableLifecycleFailure(Drained.error()))
                RecordFailure(Drained.error());
            CloseOnExecutor();
            co_return;
        }

        AccountId_ = AuthenticationConnection->AccountId();
        Identity_ = std::string(AuthenticationConnection->Identity());
        AccountLease_ = AuthenticationConnection->TakeAuthLease();
        const auto Drained = co_await CloseAndDrainAuthenticationConnection(AuthenticationConnection);
        if (!Drained)
        {
            if (!IsRetryableLifecycleFailure(Drained.error()))
            {
                RecordFailure(Drained.error());
                CloseOnExecutor();
                co_return;
            }
        }
        if (Closed_)
        {
            co_return;
        }
        if (!AccountLease_)
        {
            CloseOnExecutor();
            co_return;
        }

        Authenticated_ = true;
        if (Options_.OnAuthentication)
            (void)Options_.OnAuthentication(Prism::Fault::Code::Success);
        for (auto& Stream : PendingStreams_)
        {
            if (Failure_.Load().Failed())
                RetainFailedCarrier(std::move(Stream));
            else
                StartStream(std::move(Stream), std::nullopt);
        }
        PendingStreams_.clear();
        if (PendingDatagram_ && !Failure_.Load().Failed())
        {
            StartDatagram(PendingDatagram_, PendingDatagramTransport_);
        }
    }

    auto ConnAdmit::StartStream(Prism::SharedIoTransport Stream, std::optional<InputReservation> Input)
        -> void
    {
        if (!Stream)
            return;
        if (Closed_ || !Authenticated_)
        {
            if (Input)
                QueueRejectedTransmission(std::move(Stream), std::move(*Input));
            else
                QueueRejectedTransmission(std::move(Stream));
            return;
        }
        auto StreamLease = AccountLease_.TryAcquireStream();
        if (!StreamLease)
        {
            if (Input)
                QueueRejectedTransmission(std::move(Stream), std::move(*Input));
            else
                QueueRejectedTransmission(std::move(Stream));
            return;
        }
        const auto Id = NextStreamId_++;
        SharedConn Connection;
        std::shared_ptr<Net::cancellation_signal> Cancellation;
        try
        {
            Connection = std::make_shared<Conn<>>(Stream, Options_.Uuid);
            Connection->MarkAuthenticated(AccountId_, {}, Identity_);
            Cancellation = std::make_shared<Net::cancellation_signal>();
            ActiveStreams_.emplace(Id, ActiveStream{Connection, {}, Cancellation});
        }
        catch (...)
        {
            const auto Failure = std::current_exception();
            RecordFatal(Failure);
            if (Input)
            {
                InputEvent Event;
                Event.Carrier = std::move(Stream);
                Event.Reservation.emplace(std::move(*Input));
                StoreFailedInput(std::move(Event));
            }
            else
                RetainFailedCarrier(std::move(Stream));
            return;
        }
        if (!Children_.Enter())
        {
            if (!Closed_)
            {
                RecordFailure({Prism::Fault::Code::Blocked});
                Children_.Block();
            }
            (void)CloseTransmission(Connection);
            ActiveStreams_.erase(Id);
            MaybeFinishClose();
            return;
        }

        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Executor_, Self->ServeStream(Id, Connection, std::move(*StreamLease)),
                [Self, Id, Cancellation](std::exception_ptr Error, StreamTaskResult Result)
                {
                    (void)Cancellation;
                    Self->FinishStream(Id, std::move(Error), std::move(Result));
                });
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            Children_.Block();
        }
    }

    auto ConnAdmit::StartDatagram(Prism::Quic::SharedDatagramProvider Provider,
        Prism::SharedIoTransport Transport)
        -> void
    {
        if (!Provider)
            return;
        if (!Transport)
            Transport = std::make_shared<Prism::Quic::DgramLink>(Provider);
        if (Closed_ || !Authenticated_ || ActiveDatagram_)
        {
            QueueRejectedTransmission(std::move(Transport));
            return;
        }
        if (!Children_.Enter())
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            InputEvent Event;
            Event.Provider = Provider;
            Event.Carrier = std::move(Transport);
            StoreFailedInput(std::move(Event));
            Children_.Block();
            return;
        }
        ActiveDatagram_ = Provider;
        ActiveDatagramTransport_ = Transport;
        DatagramTaskFinished_ = false;
        PendingDatagram_.reset();
        PendingDatagramTransport_.reset();
        auto Cancellation = std::make_shared<Net::cancellation_signal>();
        DatagramCancellation_ = Cancellation;
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Executor_, Self->ServeDatagrams(Provider, Transport, Cancellation),
                [Self, Provider](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                { Self->CompleteDatagram(Provider, std::move(Error), std::move(Result)); });
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            Children_.Block();
        }
    }

    auto ConnAdmit::CompleteDatagram(Prism::Quic::SharedDatagramProvider Provider, std::exception_ptr Error,
        std::expected<void, Prism::Fault::Failure> Result) noexcept
        -> void
    {
        FinishDatagram(Provider, std::move(Error), std::move(Result));
    }

    auto ConnAdmit::RunStream(std::uint64_t Id, SharedConn Connection,
        Prism::Account::StreamLease& StreamLease)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Active = ActiveStreams_.find(Id);
        if (Active == ActiveStreams_.end() || !Active->second.Cancellation)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        const auto Cancellation = Active->second.Cancellation;
        if (Closed_)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        const auto [HandshakeStatus, Request] = co_await Connection->ReadHandshake();
        if (Closed_ || HandshakeStatus != Error::None)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        if (!Services_.Dial)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        auto Dialed = co_await Net::co_spawn(Executor_, Services_.Dial(DialRequest{Request.dst}),
            Net::bind_cancellation_slot(Cancellation->slot(), Net::use_awaitable));
        if (!Dialed)
        {
            if (Closed_ && Dialed.error().Code == Prism::Fault::Code::Canceled)
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Dialed.error());
        }
        if (auto It = ActiveStreams_.find(Id); It != ActiveStreams_.end())
        {
            It->second.Outbound = *Dialed;
        }
        if (Closed_)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (!Services_.RelayStream)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        StreamRelayRequest RelayRequest{.Request = Request,
            .Inbound = Connection,
            .Outbound = *Dialed,
            .AccountId = AccountId_,
            .Identity = Identity_,
            .Lease = std::move(StreamLease),
            .Metadata = Options_.Metadata};
        const auto Relayed = co_await Net::co_spawn(Executor_, Services_.RelayStream(std::move(RelayRequest)),
            Net::bind_cancellation_slot(Cancellation->slot(), Net::use_awaitable));
        if (!Relayed && Closed_ && Relayed.error().Code == Prism::Fault::Code::Canceled)
            co_return std::expected<void, Prism::Fault::Failure>{};
        co_return Relayed;
    }

    auto ConnAdmit::RunDatagrams(Prism::Quic::SharedDatagramProvider Provider,
        Prism::SharedIoTransport Transport)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Closed_)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (!Services_.Associations)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        const auto DatagramExecutor = [&]() -> Net::any_io_executor
        {
            const bool HasProviderExecutor = Provider && Provider->Executor();
            if (HasProviderExecutor)
            {
                return Provider->Executor();
            }
            return Executor_;
        }();
        const auto Placement = Prism::Protocols::PlaceQuicExecutor(Services_.AssociationExecutors,
            Options_.Metadata.TaskIdentity.SessionId, Executor_);
        DatagramSession_ =
            std::make_shared<DatagramSession>(DatagramSession::Options{.Executor = DatagramExecutor,
                .Transport = std::move(Transport),
                .Provider = std::move(Provider),
                .Associations = Services_.Associations,
                .Report = Services_.ReportDatagramSession,
                .AccountId = AccountId_,
                .Budget = Prism::Account::TransferFor(AccountLease_.Binding()),
                .Metadata = Options_.Metadata,
                .AssociationExecutors = Services_.AssociationExecutors,
                .AssociationExecutorOffset = [&]() -> std::size_t
                {
                    if (Placement)
                    {
                        return Placement->Offset;
                    }
                    return 0;
                }()});
        const auto Result =
            co_await Net::co_spawn(DatagramExecutor, DatagramSession_->Run(), Net::use_awaitable);
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Drained = co_await DatagramSession_->Drain();
        if (!Drained)
            co_return std::unexpected(Drained.error());
        if (!Result)
            co_return std::unexpected(Result.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::FinishStream(std::uint64_t Id, std::exception_ptr Exception,
        StreamTaskResult Result) noexcept
        -> void
    {
        if (Exception)
        {
            RecordFatal(std::move(Exception));
            Children_.Block();
            return;
        }
        const auto It = ActiveStreams_.find(Id);
        if (It == ActiveStreams_.end())
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            Children_.Block();
            return;
        }
        if (Result.CleanupFailure)
        {
            if (!IsRetryableLifecycleFailure(*Result.CleanupFailure))
            {
                RecordFailure(*Result.CleanupFailure);
            }
        }
        if (Result.OperationFailure)
        {
            ObserveStreamFailure(StreamFailureReport{.ConnectionStreamId = Id,
                .TaskIdentity = Options_.Metadata.TaskIdentity,
                .Failure = *Result.OperationFailure});
        }
        if (Result.CleanupFailure)
        {
            It->second.RetainedLease = std::move(Result.RetainedLease);
            Children_.Block();
            return;
        }
        ActiveStreams_.erase(It);
        Children_.Leave();
        MaybeFinishClose();
    }

    auto ConnAdmit::ObserveStreamFailure(StreamFailureReport Report) noexcept
        -> void
    {
        if (!Services_.ReportStreamFailure)
            return;
        try
        {
            Services_.ReportStreamFailure(std::move(Report));
        }
        catch (...)
        {
        }
    }

    auto ConnAdmit::FinishDatagram(const Prism::Quic::SharedDatagramProvider& Provider,
        std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Result) noexcept
        -> void
    {
        if (Exception)
        {
            RecordFatal(std::move(Exception));
            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        DatagramTaskFinished_ = true;
        if (!Result && !IsRetryableLifecycleFailure(Result.error()))
        {
            RecordFailure(Result.error());
        }
        if (ActiveDatagram_ != Provider)
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            Children_.Block();
            return;
        }
        const bool PhysicallyRetired = DatagramSession_ && DatagramSession_->IsRetired();
        if ((Result || PhysicallyRetired) && (!DatagramSession_ || DatagramSession_->IsRetired()))
        {
            DatagramSession_.reset();
            ActiveDatagram_.reset();
            ActiveDatagramTransport_.reset();
            DatagramCancellation_.reset();
        }
        Children_.Leave();
        if (!Result && !PhysicallyRetired)
        {
            CloseOnExecutor();
            (void)RequestOwnerClose();
        }
        MaybeFinishClose();
    }
} // namespace Prism::Tuic
