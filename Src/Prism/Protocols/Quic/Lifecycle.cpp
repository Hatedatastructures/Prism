/**
 * @file Lifecycle.cpp
 * @brief 单条 QUIC connection 的关闭、排空和真实退休实现。
 */
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Quic/Lifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Protocols
{
    namespace
    {
        /**
         * @brief 判断关闭提交是否仍在推进。
         * @param Failure 待检查的失败。
         * @return 错误为 WouldBlock 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCloseSubmissionInProgress(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Code == Prism::Fault::Code::WouldBlock;
        }

        /**
         * @brief 将当前关闭或观察回调异常映射为失败。
         * @return 映射后的失败，系统异常保留原生错误。
         * @note 须在异常处理期间调用。
         */
        [[nodiscard]] auto CurrentFailure() noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                throw;
            }
            catch (const Prism::Fault::Failure& Failure)
            {
                return Failure;
            }
            catch (const boost::system::system_error& Error)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                return Prism::Fault::FromNative(Error.code());
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable, {}};
            }
            catch (...)
            {
                return {Prism::Fault::Code::GenericError, {}};
            }
        }
    } // namespace

    QuicLife::QuicLife(QuicPrep Input)
        : Listener_(std::move(Input.Listener)), NativeTls_(Listener_.Tls), Peer_(Input.Request.Peer),
          Observer_(std::move(Input.Request.OnClosed)),
          AuthenticationObserver_(std::move(Input.Request.OnAuthentication)),
          Metadata_(std::move(Input.Request.Metadata)),
          Traffic_(std::move(Input.Traffic)), Lifetime_(Input.Lifetime),
          Generation_(std::move(Input.Generation)), GenerationUse_(std::move(Input.Request.GenerationUse)),
          Context_(Prism::Executor::IoContextOwner::Find(Listener_.Executor)),
          Reclaimer_(Prism::Executor::ExecutorReaper::Create(Listener_.Executor)), Barrier_(Reclaimer_)
    {
        (void)Barrier_.Enter();
        CloseNotification_ = std::make_shared<CloseNotification>(Executor(), MaxCloseWaiters);
    }

    QuicLife::~QuicLife() = default;

    auto QuicLife::Start()
        -> void
    {
        auto Expected = PeerChangeState::Open;
        (void)PeerChangeState_.compare_exchange_strong(Expected, PeerChangeState::Sealed,
            std::memory_order_acq_rel, std::memory_order_acquire);
        if (Server_)
        {
            Server_->Start();
        }
    }

    [[nodiscard]] auto QuicLife::ReceivePacket(const std::span<const std::byte> Payload,
        const boost::asio::ip::udp::endpoint& Peer)
        -> bool
    {
        return Server_ && Server_->ReceivePacket(Payload, Peer);
    }

    [[nodiscard]] auto QuicLife::ReceivePacketBatch(
        const std::span<const Prism::Contract::QuicIngressPacketView> Packets)
        -> std::size_t
    {
        if (!Server_ || Packets.empty())
            return 0U;
        return Server_->ReceivePacketBatch(Packets);
    }

    [[nodiscard]] auto QuicLife::State() const noexcept
        -> Prism::Contract::QuicConnectionState
    {
        if (!Server_)
        {
            return {false, true};
        }
        const auto State = Server_->State();
        return {State.HandshakeReady, State.Closed};
    }

    [[nodiscard]] auto QuicLife::SetPeerChangeHandler(Prism::Contract::QuicPeerChangeHandler Handler)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Handler)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (CloseRequest_.load(std::memory_order_acquire) != CloseRequestState::Open)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});

        auto Expected = PeerChangeState::Open;
        if (!PeerChangeState_.compare_exchange_strong(Expected, PeerChangeState::Sealed,
                std::memory_order_acq_rel, std::memory_order_acquire))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        try
        {
            auto Installed =
                std::make_shared<const Prism::Contract::QuicPeerChangeHandler>(std::move(Handler));
            PeerChangeHandler_.store(std::move(Installed), std::memory_order_release);
            return {};
        }
        catch (const std::bad_alloc&)
        {
            PeerChangeState_.store(PeerChangeState::Open, std::memory_order_release);
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            const auto Failure = CurrentFailure();
            PeerChangeState_.store(PeerChangeState::Open, std::memory_order_release);
            return std::unexpected(Failure);
        }
    }

    [[nodiscard]] auto QuicLife::RequestClose() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto State = CloseRequest_.load(std::memory_order_acquire);
        while (true)
        {
            if (const auto FirstFailure = Failure_.Load(); FirstFailure.Failed())
            {
                return std::unexpected(FirstFailure);
            }
            if (State == CloseRequestState::Failed)
            {
                return std::unexpected(Failure_.Load());
            }
            if (State == CloseRequestState::Queued || State == CloseRequestState::Finalizing ||
                State == CloseRequestState::Completed)
            {
                return {};
            }
            if (State == CloseRequestState::Submitting)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }

            if (!CanDispatch())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (!CloseRequest_.compare_exchange_weak(State, CloseRequestState::Submitting,
                    std::memory_order_acq_rel, std::memory_order_acquire))
            {
                continue;
            }

            std::expected<void, Prism::Fault::Failure> Posted;
            try
            {
                Posted = PostCloseFinalizer();
            }
            catch (...)
            {
                Posted = std::unexpected(CurrentFailure());
            }
            if (!Posted)
            {
                auto Submitting = CloseRequestState::Submitting;
                if (CloseRequest_.compare_exchange_strong(Submitting, CloseRequestState::Open,
                        std::memory_order_acq_rel))
                {
                    CloseRequest_.notify_all();
                    NotifyCloseWaiters();
                    const auto FirstFailure = Failure_.Load();
                    if (FirstFailure.Failed())
                    {
                        return std::unexpected(FirstFailure);
                    }
                    return std::unexpected(Posted.error());
                }
                CloseRequest_.notify_all();
                const auto Current = CloseRequest_.load(std::memory_order_acquire);
                if (Current == CloseRequestState::Failed)
                {
                    return std::unexpected(Failure_.Load());
                }
                if (Current == CloseRequestState::Queued || Current == CloseRequestState::Finalizing ||
                    Current == CloseRequestState::Completed)
                {
                    return {};
                }
                const auto FirstFailure = Failure_.Load();
                if (FirstFailure.Failed())
                {
                    return std::unexpected(FirstFailure);
                }
                return std::unexpected(Posted.error());
            }

            auto Submitting = CloseRequestState::Submitting;
            if (CloseRequest_.compare_exchange_strong(Submitting, CloseRequestState::Queued,
                    std::memory_order_acq_rel))
            {
                CloseRequest_.notify_all();
                NotifyCloseWaiters();
                return {};
            }
            CloseRequest_.notify_all();
            const auto Current = CloseRequest_.load(std::memory_order_acquire);
            if (Current == CloseRequestState::Failed)
            {
                return std::unexpected(Failure_.Load());
            }
            return {};
        }
    }

    [[nodiscard]] auto QuicLife::PostCloseFinalizer()
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Self = weak_from_this().lock();
        if (!Self)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return Reclaimer_->Post([Self] { Self->StartFinalizer(); });
    }

    [[nodiscard]] auto QuicLife::WaitForCloseProgress()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        CloseWaiter Waiter{CloseWaiters_};
        if (!Waiter)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        boost::system::error_code Error;
        const auto Epoch = co_await CloseNotification_->async_receive(
            boost::asio::redirect_error(boost::asio::use_awaitable, Error));
        (void)Epoch;
        if (Error)
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto QuicLife::NotifyCloseWaiters() noexcept
        -> void
    {
        if (!CloseNotification_)
            return;
        try
        {
            const auto Epoch = CloseNotificationEpoch_.fetch_add(1U, std::memory_order_acq_rel) + 1U;
            for (std::size_t Count = 0; Count < MaxCloseWaiters; ++Count)
            {
                if (!CloseNotification_->try_send(boost::system::error_code{}, Epoch))
                    break;
            }
        }
        catch (...)
        {
        }
    }

    [[nodiscard]] auto QuicLife::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainOwned(shared_from_this());
    }

    [[nodiscard]] auto QuicLife::DrainOwned(std::shared_ptr<QuicLife> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Owner->CanDispatch())
        {
            const auto Failure = Owner->Failure_.Load();
            if (Failure.Failed())
            {
                co_return std::unexpected(Failure);
            }
            if (auto State = Owner->Lifetime_.lock())
            {
                if (const auto CloseFailure = State->PendingCloseFailure())
                {
                    co_return std::unexpected(*CloseFailure);
                }
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await boost::asio::co_spawn(Owner->Executor(), Owner->DrainOnExecutor(),
            boost::asio::use_awaitable);
    }

    [[nodiscard]] auto QuicLife::DrainOnExecutor()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto CloseRequest = RequestClose();
        while (!CloseRequest && IsCloseSubmissionInProgress(CloseRequest.error()))
        {
            const auto Progress = co_await WaitForCloseProgress();
            if (!Progress)
            {
                const auto PriorFailure = Failure_.Load();
                if (PriorFailure.Failed())
                    co_return std::unexpected(PriorFailure);
                co_return std::unexpected(Progress.error());
            }
            CloseRequest = RequestClose();
        }
        if (!CloseRequest)
        {
            const auto PriorFailure = Failure_.Load();
            if (PriorFailure.Failed())
            {
                co_return std::unexpected(PriorFailure);
            }
            co_return std::unexpected(CloseRequest.error());
        }
        while (true)
        {
            const auto CurrentState = CloseRequest_.load(std::memory_order_acquire);
            if (CurrentState == CloseRequestState::Completed)
            {
                break;
            }
            if (CurrentState == CloseRequestState::Failed)
            {
                const auto PriorFailure = Failure_.Load();
                if (PriorFailure.Failed())
                {
                    co_return std::unexpected(PriorFailure);
                }
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (CurrentState == CloseRequestState::Open)
            {
                const auto RetryCode = LastRetryableFailure_.load(std::memory_order_acquire);
                if (RetryCode != Prism::Fault::Code::Success)
                {
                    co_return std::unexpected(Prism::Fault::Failure{RetryCode});
                }
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            const auto Progress = co_await WaitForCloseProgress();
            if (!Progress)
            {
                const auto PriorFailure = Failure_.Load();
                if (PriorFailure.Failed())
                {
                    co_return std::unexpected(PriorFailure);
                }
                co_return std::unexpected(Progress.error());
            }
        }
        const auto Drained = co_await Barrier_.Drain();
        if (!Drained)
        {
            const auto Failure = Failure_.Load();
            if (Failure.Failed())
            {
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(Drained.error());
        }
        const auto Failure = Failure_.Load();
        if (Failure.Failed())
        {
            co_return std::unexpected(Failure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    [[nodiscard]] auto QuicLife::NativeServer() const
        -> std::shared_ptr<Prism::Quic::Server>
    {
        return Server_;
    }

    [[nodiscard]] auto QuicLife::Options()
        -> Prism::Quic::ServerOptions
    {
        const auto NativeExecutor = ProtocolExecutor();
        Prism::Quic::ServerOptions Value;
        Value.Executor = NativeExecutor;
        Value.ProtocolExecutor = NativeExecutor;
        Value.Socket = Listener_.Socket;
        if (Listener_.Socket)
        {
            boost::system::error_code Error;
            Value.LocalEndpoint = Listener_.Socket->local_endpoint(Error);
            if (Error || Value.LocalEndpoint.port() == 0U)
                Value.LocalEndpoint = {};
        }
        Value.TlsContext = Listener_.Tls;
        Value.Sender = Listener_.Sender;
        Value.Generation = Generation_;
        Value.ExternalReceive = true;
        Value.OnClosed = [Weak = weak_from_this()]
        {
            if (auto Owner = Weak.lock())
            {
                Owner->RequestCloseFromNativeNotification();
            }
        };
        Value.OnPeerChange =
            [Weak = weak_from_this()](const boost::asio::ip::udp::endpoint& Current,
                const boost::asio::ip::udp::endpoint& Candidate) -> std::expected<void, Prism::Fault::Failure>
        {
            if (auto Owner = Weak.lock())
                return Owner->InvokePeerChange(Current, Candidate);
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        };
        return Value;
    }

    auto QuicLife::Install(Prism::Quic::ServerOptions Value)
        -> void
    {
        Server_ = std::make_shared<Prism::Quic::Server>(std::move(Value));
    }

    [[nodiscard]] auto QuicLife::Executor() const
        -> boost::asio::any_io_executor
    {
        return Reclaimer_->Executor();
    }

    [[nodiscard]] auto QuicLife::BindingClosed() const noexcept
        -> bool
    {
        const auto State = Lifetime_.lock();
        return !State || State->Closed();
    }

    [[nodiscard]] auto QuicLife::ProtocolExecutor() const
        -> boost::asio::any_io_executor
    {
        if (Listener_.ProtocolExecutor)
        {
            return Listener_.ProtocolExecutor;
        }
        return Listener_.Executor;
    }

    [[nodiscard]] auto QuicLife::SourceIp() const
        -> std::string
    {
        return Peer_.address().to_string();
    }

    [[nodiscard]] auto QuicLife::Metadata() const noexcept
        -> const Prism::Contract::RequestMetadata&
    {
        return Metadata_;
    }

    auto QuicLife::TakeAuthenticationObserver() noexcept
        -> Prism::Contract::QuicAuthenticationObserver
    {
        return std::exchange(AuthenticationObserver_, {});
    }

    auto QuicLife::RecordProtocolFailure(Prism::Fault::Failure Reason) noexcept
        -> void
    {
        if (IsCloseSubmissionInProgress(Reason))
            return;
        RecordFailure(Reason);
    }

    [[nodiscard]] auto QuicLife::CanDispatch() const noexcept
        -> bool
    {
        return (!Context_ || Context_->CanDispatch()) && Reclaimer_->CanDispatch();
    }

    auto QuicLife::RequestCloseFromNativeNotification() noexcept
        -> void
    {
        const auto Result = RequestClose();
        if (Result)
        {
            return;
        }
        if (IsCloseSubmissionInProgress(Result.error()))
        {
            return;
        }
        if (CloseRequest_.load(std::memory_order_acquire) == CloseRequestState::Failed)
        {
            return;
        }
        if (auto State = Lifetime_.lock())
        {
            State->RetainRejectedCloseRequest(Result.error());
        }
    }

    [[nodiscard]] auto QuicLife::InvokePeerChange(const boost::asio::ip::udp::endpoint& Current,
        const boost::asio::ip::udp::endpoint& Candidate)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (CloseRequest_.load(std::memory_order_acquire) != CloseRequestState::Open)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto Handler = PeerChangeHandler_.load(std::memory_order_acquire);
        if (!Handler)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        try
        {
            return (*Handler)(Current, Candidate);
        }
        catch (const Prism::Fault::Failure& Failure)
        {
            return std::unexpected(Failure);
        }
        catch (const boost::system::system_error& Error)
        {
            return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError});
        }
    }

    auto QuicLife::RecordFailure(Prism::Fault::Failure Reason) noexcept
        -> void
    {
        if (Reason.Succeeded())
        {
            Reason = {Prism::Fault::Code::Blocked};
        }
        (void)Failure_.TrySet(Reason);
        const auto First = Failure_.Load();
        Barrier_.Block();
        NotifyCloseWaiters();
        if (auto State = Lifetime_.lock())
        {
            State->Failed(First);
        }
    }

    auto QuicLife::PublishFatal(std::exception_ptr Error) noexcept
        -> void
    {
        if (Context_ && Context_->Fatal)
        {
            Context_->Fatal->Publish(std::move(Error));
        }
        RecordFailure({Prism::Fault::Code::Blocked});
    }

    auto QuicLife::StartFinalizer()
        -> void
    {
        auto State = CloseRequest_.load(std::memory_order_acquire);
        while (State == CloseRequestState::Submitting || State == CloseRequestState::Queued)
        {
            if (CloseRequest_.compare_exchange_weak(State, CloseRequestState::Finalizing,
                    std::memory_order_acq_rel, std::memory_order_acquire))
            {
                break;
            }
        }
        if (State != CloseRequestState::Submitting && State != CloseRequestState::Queued)
        {
            return;
        }
        LastRetryableFailure_.store(Prism::Fault::Code::Success, std::memory_order_release);
        CloseRequest_.notify_all();
        PeerChangeHandler_.store({}, std::memory_order_release);
        NotifyCloseWaiters();
        try
        {
            CloseProtocol();
        }
        catch (...)
        {
            PublishFatal(std::current_exception());
        }
        try
        {
            if (Server_)
            {
                Server_->Close();
            }
        }
        catch (...)
        {
            PublishFatal(std::current_exception());
        }
        auto Self = shared_from_this();
        try
        {
            auto FinalizationCompletion =
                [Self](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                if (Error)
                    Self->PublishFatal(std::move(Error));
                else
                    Self->Complete(std::move(Result));
            };
            boost::asio::co_spawn(Executor(), Self->Finalize(), std::move(FinalizationCompletion));
        }
        catch (...)
        {
            PublishFatal(std::current_exception());
            CloseRequest_.store(CloseRequestState::Failed, std::memory_order_release);
            CloseRequest_.notify_all();
        }
    }

    [[nodiscard]] auto QuicLife::Finalize()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        const auto PriorFailure = Failure_.Load();
        if (PriorFailure.Failed())
        {
            FirstFailure = std::unexpected(PriorFailure);
        }
        if (Server_)
        {
            const auto NativeDrain = co_await Server_->Drain();
            if (!NativeDrain && FirstFailure)
            {
                FirstFailure = std::unexpected(NativeDrain.error());
            }
        }
        const auto ProtocolDrain = co_await DrainProtocol();
        if (!ProtocolDrain && FirstFailure)
        {
            FirstFailure = std::unexpected(ProtocolDrain.error());
        }
        if (!FirstFailure)
        {
            co_return std::unexpected(FirstFailure.error());
        }
        const auto Identity = Metadata_.TaskIdentity;
        if (Traffic_ && Identity.SessionId.Value() != 0U)
        {
            const auto Retired = co_await Prism::Foundation::RetireTraffic(Traffic_,
                Prism::Foundation::TrafficRetirement{
                    Prism::Foundation::SessionTrafficOwner{Identity.WorkerId, Identity.SessionId}});
            if (!Retired && FirstFailure)
            {
                FirstFailure = std::unexpected(Retired.error());
            }
        }
        if (!FirstFailure)
        {
            co_return std::unexpected(FirstFailure.error());
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto QuicLife::Complete(std::expected<void, Prism::Fault::Failure> Result) noexcept
        -> void
    {
        if (!Result)
        {
            if (Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Result.error()))
            {
                LastRetryableFailure_.store(Result.error().Code, std::memory_order_release);
                CloseRequest_.store(CloseRequestState::Open, std::memory_order_release);
                CloseRequest_.notify_all();
                NotifyCloseWaiters();
                return;
            }
            RecordFailure(Result.error());
            CloseRequest_.store(CloseRequestState::Failed, std::memory_order_release);
            CloseRequest_.notify_all();
            NotifyCloseWaiters();
            return;
        }
        try
        {
            if (Observer_)
            {
                Observer_();
            }
        }
        catch (...)
        {
            const auto ObserverFailure = CurrentFailure();
            Observer_ = {};
            RecordFailure(ObserverFailure);
            CloseRequest_.store(CloseRequestState::Failed, std::memory_order_release);
            CloseRequest_.notify_all();
            NotifyCloseWaiters();
            return;
        }
        Observer_ = {};
        Listener_ = {};
        CloseRequest_.store(CloseRequestState::Completed, std::memory_order_release);
        CloseRequest_.notify_all();
        NotifyCloseWaiters();
        if (auto State = Lifetime_.lock())
        {
            State->Finished(this);
        }
        Barrier_.Seal();
        GenerationUse_ = {};
        Barrier_.Leave();
    }

} // namespace Prism::Protocols
