/**
 * @file Lifetime.cpp
 * @brief Hysteria2 admission 关闭与子任务退休实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/Admission.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/QuicSession.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/StreamSession.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/this_coro.hpp>

#include <cassert>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Hysteria2
{
    namespace
    {
        /** @brief 生命周期 attempt 的暂时性错误不能写入 admission 持久首因。 */
        [[nodiscard]] auto IsRetryableLifecycleFailure(const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            return Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Failure);
        }

        [[nodiscard]] auto DrainDatagram(std::shared_ptr<DatagramSession> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            std::expected<void, Prism::Fault::Failure> Result;
            std::exception_ptr Error;
            try
            {
                Result = co_await Owner->Drain();
            }
            catch (...)
            {
                Error = std::current_exception();
            }
            if (Error)
                co_return std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Error)));
            co_return Result;
        }

        /** @brief 在 admission strand 删除对象，并在析构返回后才归还协议退休预约。 */
        auto FinalizeAdmission(Net::any_io_executor Executor, ConnAdmit* Value,
            std::shared_ptr<Detail::ProtocolRetirementGuard> Retirement) noexcept
            -> void
        {
            auto PostedRetirement = Retirement;
            try
            {
                Net::dispatch(Executor,
                    [Value, Retirement = std::move(PostedRetirement)]() mutable noexcept
                    {
                        delete Value;
                        Retirement.reset();
                    });
            }
            catch (...)
            {
                delete Value;
            }
            Retirement.reset();
        }
    } // namespace

    auto CloseStream(const Prism::Quic::SharedStreamProvider& Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Provider)
        {
            return {};
        }
        try
        {
            return Provider->Close();
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto CloseDatagram(const Prism::Quic::SharedDatagramProvider& Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Provider)
        {
            return {};
        }
        try
        {
            Provider->Cancel();
            Provider->Close();
            return {};
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto ConnAdmit::Create(AdmissionOptions Options, AdmissionServices Services)
        -> std::expected<std::shared_ptr<ConnAdmit>, Prism::Fault::Failure>
    {
        if (!Options.Executor || !Options.AuthSession)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto StreamLimit = std::vector<Prism::Quic::SharedStreamProvider>{}.max_size();
        if (Options.MaxPendingBidiStreams > StreamLimit)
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
        const auto Executor = Admission->Executor_;
        std::shared_ptr<Detail::ProtocolRetirementGuard> Retirement;
        if (const auto* Finalization =
                Admission->Services_.ReportDatagram.target<Detail::AdmissionServiceFinalization>())
        {
            Retirement = Finalization->Retirement;
        }
        try
        {
            return std::shared_ptr<ConnAdmit>(Admission,
                [Executor, Retirement = std::move(Retirement)](ConnAdmit* Value) mutable noexcept
                { FinalizeAdmission(Executor, Value, std::move(Retirement)); });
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
          AuthSession_(Options_.AuthSession), Children_(Prism::Executor::ExecutorReaper::Create(Executor_))
    {
        PendingStreams_.reserve(Options_.MaxPendingBidiStreams);
    }

    ConnAdmit::~ConnAdmit() noexcept
    {
        assert(Prism::Executor::RunningInThisThread(Executor_) || Closed_);
        if (Prism::Executor::RunningInThisThread(Executor_))
        {
            CloseOnExecutor();
        }
    }

    auto ConnAdmit::HandleEvent(Prism::Http3::ServerEvent Event)
        -> Net::awaitable<Prism::Http3::SessionAction>
    {
        co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (Failure_.Load().Failed())
        {
            if (auto* Raw = std::get_if<Prism::Http3::RawStreamEvent>(&Event))
            {
                const auto Closed = CloseStream(Raw->Provider);
                if (!Closed)
                    RecordAttemptFailure(Closed.error());
            }
            co_return Prism::Http3::SessionAction{};
        }
        if (Closed_)
        {
            LastError_ = AdmissionError::Closed;
            co_return Prism::Http3::SessionAction{};
        }
        if (auto* Request = std::get_if<Prism::Http3::RequestEvent>(&Event))
        {
            const auto StreamId = Request->StreamId;
            auto Result = AuthSession_->HandleRequest(std::move(*Request));
            if (!Result)
            {
                LastError_ = MapAuthError(Result.error());
                if (Result.error() == AuthError::Closed)
                {
                    co_return Prism::Http3::SessionAction{};
                }
                if (Result.error() == AuthError::Unauthorized && Options_.OnAuthentication &&
                    Options_.OnAuthentication(Prism::Fault::Code::Unauth))
                {
                    CloseOnExecutor();
                    co_return Prism::Http3::SessionAction{};
                }
                co_return Prism::Http3::SessionAction(BuildAuthFailureResponse(StreamId, Result.error()));
            }
            Authenticated_ = true;
            if (Options_.OnAuthentication)
                (void)Options_.OnAuthentication(Prism::Fault::Code::Success);
            LastError_.reset();
            RemovePendingStream(Request->StreamId);
            StartPendingChildren();
            co_return Prism::Http3::SessionAction(std::move(*Result));
        }
        if (auto* Raw = std::get_if<Prism::Http3::RawStreamEvent>(&Event))
        {
            if (!Authenticated_)
            {
                if (PendingStreams_.size() >= Options_.MaxPendingBidiStreams)
                {
                    const auto Closed = CloseStream(Raw->Provider);
                    if (!Closed)
                        RecordAttemptFailure(Closed.error());
                    LastError_ = AdmissionError::StreamQuota;
                }
                else
                {
                    PendingStreams_.push_back(Raw->Provider);
                }
                co_return Prism::Http3::SessionAction{};
            }
            StartStream(Raw->Provider);
            co_return Prism::Http3::SessionAction{Prism::Http3::StreamMode::Opaque};
        }
        co_return Prism::Http3::SessionAction{};
    }

    auto ConnAdmit::OnDatagram(Prism::Quic::SharedDatagramProvider Provider)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Provider)
            return {};
        const auto ExistingFailure = Failure_.Load();
        if (ExistingFailure.Failed())
            return std::unexpected(ExistingFailure);
        auto Identity = DatagramIdentity_.load(std::memory_order_acquire);
        if (Identity == Provider)
            return {};
        if (Identity ||
            !DatagramIdentity_.compare_exchange_strong(Identity, Provider, std::memory_order_acq_rel))
        {
            if (Identity == Provider)
                return {};
            RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            return std::unexpected(Failure_.Load());
        }
        DatagramIngress_.store(Provider, std::memory_order_release);
        auto Self = shared_from_this();
        try
        {
            Net::dispatch(Executor_, [Self] { Self->AdmitPendingDatagram(); });
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            return std::unexpected(Failure_.Load());
        }
        return {};
    }

    auto ConnAdmit::AdmitPendingDatagram()
        -> void
    {
        try
        {
            auto Provider = DatagramIngress_.exchange({}, std::memory_order_acq_rel);
            if (Provider)
                AdmitDatagram(std::move(Provider));
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
        }
    }

    auto ConnAdmit::AdmitDatagram(Prism::Quic::SharedDatagramProvider Provider)
        -> void
    {
        if (Failure_.Load().Failed())
        {
            FailedDatagramProvider_ = Provider;
            return;
        }
        if (Closed_ || !Provider)
        {
            const auto Closed = CloseDatagram(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
            return;
        }
        if (!Authenticated_)
        {
            if (PendingDatagram_ || PendingDatagrams_ >= Options_.MaxPendingDatagrams)
            {
                const auto Closed = CloseDatagram(Provider);
                if (!Closed)
                    RecordAttemptFailure(Closed.error());
                LastError_ = AdmissionError::DatagramQuota;
                return;
            }
            PendingDatagram_ = std::move(Provider);
            ++PendingDatagrams_;
            return;
        }
        StartDatagram(std::move(Provider));
    }

    auto ConnAdmit::Close()
        -> void
    {
        if (CloseQueued_.exchange(true, std::memory_order_acq_rel))
            return;
        auto Self = shared_from_this();
        try
        {
            Net::dispatch(Executor_, [Self] { Self->CloseOnExecutor(); });
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
        }
    }

    auto ConnAdmit::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Self = shared_from_this();
        (void)Self;
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (OwnerCloseFailure_)
            RetryOwnerClose_ = true;
        AdmitPendingDatagram();
        CloseOnExecutor();
        if (ActiveDatagram_)
        {
            const auto Owner = ActiveDatagram_;
            const auto Result = co_await DrainDatagram(Owner);
            if (!Result)
            {
                if (IsRetryableLifecycleFailure(Result.error()))
                    co_return std::unexpected(Result.error());
                if (!Prism::Protocols::DatagramFailure::IsPeerClose(Result.error()) || !Owner->IsRetired())
                    RecordAttemptFailure(Result.error());
            }
        }
        if (FailedDatagramOwner_)
        {
            const auto Owner = FailedDatagramOwner_;
            const auto Result = co_await DrainDatagram(Owner);
            if (!Result)
            {
                if (IsRetryableLifecycleFailure(Result.error()))
                    co_return std::unexpected(Result.error());
                if (!Prism::Protocols::DatagramFailure::IsPeerClose(Result.error()) || !Owner->IsRetired())
                    RecordAttemptFailure(Result.error());
            }
            if (Owner->IsRetired())
            {
                if (FailedDatagramOwner_ == Owner)
                    FailedDatagramOwner_.reset();
            }
        }
        const auto Drained = co_await Children_.Drain();
        MaybeFinishClose();
        const auto Failure = Failure_.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        if (OwnerCloseFailure_)
        {
            co_return std::unexpected(*OwnerCloseFailure_);
        }
        if (!Drained)
            co_return std::unexpected(Drained.error());
        if (!ActiveStreams_.empty() || ActiveDatagram_ || FailedStreamProvider_ || FailedStreamOwner_ ||
            FailedDatagramProvider_ || FailedDatagramOwner_)
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            co_return std::unexpected(Failure_.Load());
        }
        DatagramIngress_.store({}, std::memory_order_release);
        DatagramIdentity_.store({}, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::OnClosed()
        -> void
    {
        Close();
    }

    auto ConnAdmit::Authenticated() const noexcept
        -> bool
    {
        return Authenticated_ && AuthSession_->Authenticated();
    }

    auto ConnAdmit::Closed() const noexcept
        -> bool
    {
        return Closed_;
    }

    auto ConnAdmit::LastError() const noexcept
        -> std::optional<AdmissionError>
    {
        return LastError_;
    }

    auto ConnAdmit::FinishStream(const std::uint64_t Id, const Prism::Fault::Code Status) noexcept
        -> void
    {
        if (Status == Prism::Fault::Code::GenericError)
        {
            RecordFailure({Status});
        }
        ActiveStreams_.erase(Id);
        Children_.Leave();
        MaybeFinishClose();
    }

    auto ConnAdmit::FinishDatagram(std::exception_ptr Error) noexcept
        -> void
    {
        if (Error)
        {
            const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Error));
            if (!Prism::Protocols::DatagramFailure::IsPeerClose(Failure) || !ActiveDatagram_ ||
                !ActiveDatagram_->IsRetired())
                RecordAttemptFailure(Failure);
        }
        if (ActiveDatagram_)
        {
            if (!ActiveDatagram_->IsRetired())
            {
                FailedDatagramOwner_ = std::move(ActiveDatagram_);
            }
            else
                ActiveDatagram_.reset();
        }
        Children_.Leave();
        MaybeFinishClose();
    }

    auto ConnAdmit::IsReadyToFinishClose() const noexcept
        -> bool
    {
        return Closed_ && ActiveStreams_.empty() && !ActiveDatagram_ && !FailedDatagramOwner_;
    }

    auto ConnAdmit::MaybeFinishClose() noexcept
        -> void
    {
        if (!IsReadyToFinishClose())
        {
            return;
        }
        AuthSession_->Close();
        const auto CloseResult = RequestOwnerClose();
        if (!CloseResult)
            return;
    }

    auto ConnAdmit::CloseOnExecutor() noexcept
        -> void
    {
        if (Closed_)
        {
            if (ActiveDatagram_)
            {
                const auto Closed = ActiveDatagram_->Close();
                if (!Closed)
                    RecordAttemptFailure(Closed.error());
            }
            MaybeFinishClose();
            return;
        }
        Closed_ = true;
        Children_.Seal();
        for (auto& Provider : PendingStreams_)
        {
            const auto Closed = CloseStream(Provider);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
        }
        PendingStreams_.clear();
        const auto PendingDatagramClosed = CloseDatagram(PendingDatagram_);
        if (!PendingDatagramClosed)
            RecordAttemptFailure(PendingDatagramClosed.error());
        PendingDatagram_.reset();
        PendingDatagrams_ = 0;
        for (auto& [Id, Child] : ActiveStreams_)
        {
            (void)Id;
            Child->Close();
        }
        if (ActiveDatagram_)
        {
            const auto Closed = ActiveDatagram_->Close();
            if (!Closed)
                RecordAttemptFailure(Closed.error());
        }
        if (FailedStreamOwner_)
            FailedStreamOwner_->Close();
        else
        {
            const auto Closed = CloseStream(FailedStreamProvider_);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
        }
        if (FailedDatagramOwner_)
        {
            const auto Closed = FailedDatagramOwner_->Close();
            if (!Closed)
                RecordAttemptFailure(Closed.error());
        }
        else
        {
            const auto Closed = CloseDatagram(FailedDatagramProvider_);
            if (!Closed)
                RecordAttemptFailure(Closed.error());
        }
        MaybeFinishClose();
    }

    auto ConnAdmit::RecordAttemptFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!IsRetryableLifecycleFailure(Failure))
        {
            RecordFailure(std::move(Failure));
        }
    }

    auto ConnAdmit::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::Blocked};
        if (!Failure_.TrySet(Failure))
            return;
        Children_.Block();
        if (Prism::Executor::RunningInThisThread(Executor_))
        {
            const auto CloseResult = RequestOwnerClose();
            if (!CloseResult)
                return;
        }
        else
        {
            Close();
        }
    }

    auto ConnAdmit::RecordFatal(std::exception_ptr Error) noexcept
        -> void
    {
        Fatal_->Publish(std::move(Error));
        RecordFailure({Prism::Fault::Code::Blocked});
    }

    auto ConnAdmit::RequestOwnerClose() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (CloseOwnerAccepted_)
            return {};
        if (OwnerCloseFailure_)
        {
            if (!RetryOwnerClose_)
                return std::unexpected(*OwnerCloseFailure_);
            RetryOwnerClose_ = false;
        }
        if (!Options_.CloseOwner)
        {
            CloseOwnerAccepted_ = true;
            OwnerCloseFailure_.reset();
            return {};
        }
        try
        {
            const auto Result = Options_.CloseOwner();
            if (!Result)
            {
                if (!OwnerCloseFailure_)
                    OwnerCloseFailure_ = Result.error();
                return std::unexpected(*OwnerCloseFailure_);
            }
            CloseOwnerAccepted_ = true;
            OwnerCloseFailure_.reset();
            return {};
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            if (!OwnerCloseFailure_)
                OwnerCloseFailure_ = Failure;
            return std::unexpected(*OwnerCloseFailure_);
        }
    }
} // namespace Prism::Hysteria2
