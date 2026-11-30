/**
 * @file AdmissionRuntime.cpp
 * @brief Hysteria2 admission 认证、stream 与 datagram 子任务运行实现。
 */
#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Common/QuicPreparation.hpp>
#include <Prism/Protocols/Hysteria2/Admission.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Session.hpp>
#include <Prism/Protocols/Hysteria2/Detail/Admission.hpp>
#include <Prism/Protocols/Hysteria2/StreamSession.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>

#include <cstdint>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Hysteria2
{
    auto ConnectionAdmission::StartPendingChildren() -> void
    {
        while (!PendingStreams_.empty() && !Failure_.Load().Failed())
        {
            auto Provider = std::move(PendingStreams_.front());
            PendingStreams_.erase(PendingStreams_.begin());
            StartStream(std::move(Provider));
        }
        if (PendingDatagram_ && !Failure_.Load().Failed())
        {
            auto Provider = std::move(PendingDatagram_);
            PendingDatagrams_ = 0;
            StartDatagram(std::move(Provider));
        }
    }

    auto ConnectionAdmission::RemovePendingStream(const std::int64_t StreamId) -> void
    {
        for (auto It = PendingStreams_.begin(); It != PendingStreams_.end();)
        {
            if (*It && (*It)->StreamId() == StreamId)
            {
                It = PendingStreams_.erase(It);
            }
            else
            {
                ++It;
            }
        }
    }

    auto ConnectionAdmission::StartStream(Prism::Quic::SharedStreamProvider Provider) -> void
    {
        if (Failure_.Load().Failed())
        {
            FailedStreamProvider_ = Provider;
            return;
        }
        if (Closed_ || !Authenticated_ || !Provider)
        {
            const auto Closed = CloseStream(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
            return;
        }
        auto Lease = AuthSession_->AcquireStream();
        if (!Lease)
        {
            const auto Closed = CloseStream(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
            LastError_ = MapAuthError(Lease.error());
            return;
        }
        const auto RetainedProvider = Provider;
        if (!Children_.Enter())
        {
            FailedStreamProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::Blocked});
            return;
        }
        const auto Id = NextChildId_++;
        auto Self = shared_from_this();
        std::shared_ptr<StreamSession> Child;
        try
        {
            Child = StreamSession::Create(
                StreamSession::Options{Executor_, Id, std::move(Provider), AuthSession_->AccountId(),
                    std::string(AuthSession_->Identity()), std::move(*Lease), Services_,
                    [Weak = std::weak_ptr<ConnectionAdmission>(Self)](const std::uint64_t ChildId,
                        const Prism::Fault::Code Status)
                    {
                        if (auto Owner = Weak.lock())
                            Owner->FinishStream(ChildId, Status);
                    },
                    Options_.Metadata});
        }
        catch (const std::bad_alloc&)
        {
            Children_.Leave();
            FailedStreamProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
            return;
        }
        catch (...)
        {
            Children_.Leave();
            FailedStreamProvider_ = RetainedProvider;
            RecordFatal(std::current_exception());
            return;
        }
        if (!Child)
        {
            Children_.Leave();
            FailedStreamProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            return;
        }
        try
        {
            ActiveStreams_.emplace(Id, Child);
        }
        catch (const std::bad_alloc&)
        {
            Children_.Leave();
            FailedStreamProvider_ = RetainedProvider;
            FailedStreamOwner_ = std::move(Child);
            RecordFailure({Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
            return;
        }
        catch (...)
        {
            Children_.Leave();
            FailedStreamProvider_ = RetainedProvider;
            FailedStreamOwner_ = std::move(Child);
            RecordFatal(std::current_exception());
            return;
        }
        try
        {
            Child->Start();
        }
        catch (...)
        {
            FailedStreamOwner_ = std::move(Child);
            RecordFatal(std::current_exception());
        }
    }

    auto ConnectionAdmission::StartDatagram(Prism::Quic::SharedDatagramProvider Provider) -> void
    {
        if (Failure_.Load().Failed())
        {
            FailedDatagramProvider_ = Provider;
            return;
        }
        if (Closed_ || !Authenticated_ || !Provider || ActiveDatagram_)
        {
            const auto Closed = CloseDatagram(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
            return;
        }
        auto Lease = AuthSession_->AcquireStream();
        if (!Lease)
        {
            const auto Closed = CloseDatagram(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
            LastError_ = AdmissionError::DatagramQuota;
            return;
        }
        const auto RetainedProvider = Provider;
        const auto DatagramExecutor = Provider->Executor();
        if (!Children_.Enter())
        {
            FailedDatagramProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::Blocked});
            return;
        }
        auto Self = shared_from_this();
        std::shared_ptr<DatagramSession> Child;
        try
        {
            const auto Placement = Prism::Protocols::PlaceQuicExecutor(Services_.AssociationExecutors,
                Options_.Metadata.TaskIdentity.SessionId, Executor_);
            const auto AssociationOffset = Placement ? Placement->Offset : 0;
            Child = DatagramSession::Create(DatagramSession::Options{DatagramExecutor, std::move(Provider),
                std::move(*Lease), AuthSession_->AccountId(), Services_,
                [Weak = std::weak_ptr<ConnectionAdmission>(Self)](std::exception_ptr Error)
                {
                    if (auto Owner = Weak.lock())
                        Owner->FinishDatagram(Error);
                },
                Options_.Metadata,
                [Weak = std::weak_ptr<ConnectionAdmission>(Self)](Prism::Fault::Failure Failure)
                {
                    if (auto Owner = Weak.lock(); Owner && !IsDatagramPeerClose(Failure))
                        Owner->RecordAttemptFailure(Failure);
                },
                Services_.AssociationExecutors, Executor_, AssociationOffset});
        }
        catch (const std::bad_alloc&)
        {
            Children_.Leave();
            FailedDatagramProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
            return;
        }
        catch (...)
        {
            Children_.Leave();
            FailedDatagramProvider_ = RetainedProvider;
            auto Error = std::current_exception();
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(Error));
            RecordFatal(std::move(Error));
            return;
        }
        if (!Child)
        {
            Children_.Leave();
            FailedDatagramProvider_ = RetainedProvider;
            RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            return;
        }
        ActiveDatagram_ = Child;
        try
        {
            Child->Start();
        }
        catch (...)
        {
            FailedDatagramOwner_ = Child;
            if (!Child->IsStarted())
            {
                ActiveDatagram_.reset();
                Children_.Leave();
            }
            auto Error = std::current_exception();
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(Error));
            RecordFatal(std::move(Error));
        }
    }

    auto ConnectionAdmission::MapAuthError(const AuthError Error) noexcept -> AdmissionError
    {
        switch (Error)
        {
        case AuthError::StreamQuota:
            return AdmissionError::StreamQuota;
        case AuthError::Closed:
            return AdmissionError::Closed;
        case AuthError::InvalidRequest:
            return AdmissionError::InvalidRequest;
        default:
            return AdmissionError::AuthenticationRequired;
        }
    }
} // namespace Prism::Hysteria2
