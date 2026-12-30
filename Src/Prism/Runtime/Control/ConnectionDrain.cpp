/**
 * @file ConnectionDrain.cpp
 * @brief 监听准入退役管理器实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>

#include <memory>
#include <system_error>
#include <utility>

namespace
{
    /**
     * @brief 为入站载体选择对应的关闭存储。
     * @param Transport 可选的入站载体。
     * @return 载体执行域的存储；载体为空时返回进程存储。
     */
    [[nodiscard]] auto SelectStorage(const Prism::SharedIoTransport& Transport)
        -> std::shared_ptr<Prism::Executor::CloseStore>
    {
        if (Transport)
        {
            return Prism::Executor::IoContextOwner::Storage(Transport->Executor());
        }
        return Prism::Executor::CloseStore::ProcessStorage();
    }
} // namespace

namespace Prism::Runtime::Detail
{
    auto SessionAdmissionState::RetainSession(std::shared_ptr<Prism::Runtime::Session> Owner) noexcept
        -> void
    {
        SessionOwner.store(std::move(Owner), std::memory_order_release);
    }

    auto SessionAdmissionState::ReleaseSession() noexcept
        -> void
    {
        SessionOwner.store({}, std::memory_order_release);
    }

    ConnectionDrain::ConnectionDrain(Options Input)
        : Transport_(std::move(Input.Transport)), Reservation_(std::move(Input.Reservation)),
          CloseAction_(std::move(Input.CloseAction)), SessionState_(std::move(Input.SessionState)),
          Storage_(SelectStorage(Transport_))
    {
        if (Transport_)
        {
            if (const auto Activity = Transport_->Activity())
            {
                Reclaimer_ = Prism::Executor::ExecutorReaper::Create(Activity->Executor());
            }
        }
    }

    auto ConnectionDrain::MarkSessionStarted() noexcept
        -> void
    {
        if (SessionState_)
            SessionState_->Started.store(true, std::memory_order_release);
    }

    auto ConnectionDrain::RetainSession(std::shared_ptr<Prism::Runtime::Session> SessionOwner) noexcept
        -> void
    {
        if (SessionState_)
            SessionState_->RetainSession(std::move(SessionOwner));
    }

    auto ConnectionDrain::ConfigureSession(std::shared_ptr<Prism::Executor::PrepAction> CloseAction,
        std::shared_ptr<SessionAdmissionState> SessionState) noexcept
        -> void
    {
        CloseAction_ = std::move(CloseAction);
        SessionState_ = std::move(SessionState);
    }

    auto ConnectionDrain::Start() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || HasTerminalSessionFailure())
            return;
        StartOwner();
    }

    auto ConnectionDrain::RequestRetirement() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || HasTerminalSessionFailure())
            return;
        if (Blocked_.exchange(false, std::memory_order_acq_rel))
            Started_.store(false, std::memory_order_release);
        if (CanDispatch())
            DispatchUnavailable_.store(false, std::memory_order_release);
        Start();
    }

    auto ConnectionDrain::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto ConnectionDrain::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return DispatchUnavailable_.load(std::memory_order_acquire);
    }

    auto ConnectionDrain::MarkSessionDrained() noexcept
        -> void
    {
        if (!SessionState_)
            return;
        SessionState_->Drained.store(true, std::memory_order_release);
        // 正常会话完成时载体活动大多已物理退休；同步直接释放配额，跳过额外的 Storage_->Retain 与 co_spawn。
        if (!Retired_.load(std::memory_order_acquire) && !HasTerminalSessionFailure() &&
            !Blocked_.load(std::memory_order_acquire) && Transport_)
        {
            if (const auto Activity = Transport_->Activity(); Activity && Activity->IsRetired())
            {
                if (!Started_.exchange(true, std::memory_order_acq_rel))
                {
                    SessionState_->ReleaseSession();
                    Retired_.store(true, std::memory_order_release);
                    if (Reservation_)
                        Reservation_->Release();
                    return;
                }
            }
        }
        RequestRetirement();
    }

    auto ConnectionDrain::MarkSessionRetryableFailure(Prism::Fault::Failure Error) noexcept
        -> void
    {
        if (!SessionState_ || SessionState_->Drained.load(std::memory_order_acquire))
            return;
        Failure_.Record(Error);
        SessionState_->Retryable.store(true, std::memory_order_release);
        Storage_->Retain(shared_from_this());
        Start();
    }

    auto ConnectionDrain::MarkSessionTerminalFailure(Prism::Fault::Failure Error) noexcept
        -> void
    {
        if (SessionState_ && SessionState_->Drained.load(std::memory_order_acquire))
            return;
        if (SessionState_)
        {
            if (!SessionState_->TerminalFailure.TrySet(Error))
            {
                Error = SessionState_->TerminalFailure.Load();
            }
            SessionState_->Terminal.store(true, std::memory_order_release);
        }
        Storage_->Retain(shared_from_this());
        RecordTerminalFailure(Error);
        StartOwner();
    }

    ConnectionDrain::DispatchCompletion::DispatchCompletion(std::shared_ptr<ConnectionDrain> Value,
        const std::uint64_t ValueGeneration) noexcept
        : Owner(std::move(Value)), Generation(ValueGeneration)
    {
    }

    ConnectionDrain::DispatchCompletion::DispatchCompletion(DispatchCompletion&& Other) noexcept
        : Owner(std::move(Other.Owner)), Generation(Other.Generation), Error(std::move(Other.Error)),
          Invoked(Other.Invoked)
    {
    }

    ConnectionDrain::DispatchCompletion::~DispatchCompletion() noexcept
    {
        if (!Owner)
            return;
        if (!Invoked)
            Owner->OnDispatchDropped(Generation);
        else
            Owner->OnDispatchCompleted(Generation, Error);
    }

    auto ConnectionDrain::DispatchCompletion::operator()(std::exception_ptr Value) noexcept
        -> void
    {
        Invoked = true;
        Error = std::move(Value);
    }

    auto ConnectionDrain::HasTerminalSessionFailure() const noexcept
        -> bool
    {
        if (!SessionState_)
            return false;
        return SessionState_->Terminal.load(std::memory_order_acquire);
    }

    auto ConnectionDrain::StartOwner() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || Started_.exchange(true))
            return;
        try
        {
            const auto Owner = shared_from_this();
            Storage_->Retain(Owner);
            if (!Transport_ || !Transport_->Activity())
            {
                Block({Prism::Fault::Code::InvalidArgument});
                return;
            }
            const auto Generation = DispatchGeneration_.fetch_add(1, std::memory_order_acq_rel) + 1U;
            Net::co_spawn(Transport_->Activity()->Executor(), Run(Owner),
                DispatchCompletion(Owner, Generation));
        }
        catch (const std::system_error& Error)
        {
            const auto Failure = Prism::Fault::FromNative(Error.code());
            if (CanDispatch())
                Block(Failure);
            else
                BlockDispatch(Failure);
        }
        catch (...)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            if (CanDispatch())
                Block(Failure);
            else
                BlockDispatch(Failure);
        }
    }

    namespace
    {
        /**
         * @brief 选择取消与关闭控制结果中的首个失败。
         * @param Canceled 取消操作返回结果。
         * @param Closed 关闭操作返回结果。
         * @return 取消失败时返回取消结果，否则返回关闭结果。
         */
        [[nodiscard]] auto SelectControlFailure(const Prism::IoTransport::ControlResult& Canceled,
            const Prism::IoTransport::ControlResult& Closed) noexcept
            -> Prism::IoTransport::ControlResult
        {
            if (!Canceled)
            {
                return Canceled;
            }
            return Closed;
        }

        /**
         * @brief 为未物理退休的排空结果提取失败原因。
         * @param Drained 活动排空返回的结果。
         * @return 排空带错误时保留原错误，否则返回 Blocked。
         */
        [[nodiscard]] auto SelectDrainFailure(
            const std::expected<void, Prism::Fault::Failure>& Drained) noexcept
            -> Prism::Fault::Failure
        {
            if (!Drained)
            {
                return Drained.error();
            }
            return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
    } // namespace

    auto ConnectionDrain::Run(std::shared_ptr<ConnectionDrain> Owner)
        -> Net::awaitable<void>
    {
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (Owner->SessionState_ && !Owner->HasTerminalSessionFailure() &&
                Owner->SessionState_->Started.load(std::memory_order_acquire) &&
                !Owner->SessionState_->Drained.load(std::memory_order_acquire))
            {
                if (Owner->SessionState_->Retryable.exchange(false, std::memory_order_acq_rel))
                {
                    if (!co_await ResumeSession(Owner))
                        co_return;
                }
                else
                {
                    Owner->WaitForSessionDrain();
                    if (Owner->SessionState_->Drained.load(std::memory_order_acquire) ||
                        Owner->HasTerminalSessionFailure() ||
                        Owner->SessionState_->Retryable.load(std::memory_order_acquire))
                        Owner->RetryRequested_.store(true, std::memory_order_release);
                    co_return;
                }
            }
            if (Owner->CloseAction_)
            {
                const auto Submitted = Owner->CloseAction_->Submit();
                if (!Submitted)
                {
                    if (Owner->CloseAction_->IsDispatchUnavailable())
                        Owner->BlockDispatch(Submitted.error());
                    else
                        Owner->Block(Submitted.error());
                    co_return;
                }
                const auto Delivered = co_await Owner->CloseAction_->Await();
                if (!Delivered)
                {
                    if (Owner->CloseAction_->IsDispatchUnavailable())
                        Owner->BlockDispatch(Delivered.error());
                    else
                        Owner->Block(Delivered.error());
                    co_return;
                }
            }
            else
            {
                const auto Canceled = Owner->Transport_->Cancel();
                const auto Closed = Owner->Transport_->Close();
                const auto Failed = SelectControlFailure(Canceled, Closed);
                if (!Failed)
                {
                    if (!Owner->CanDispatch())
                        Owner->BlockDispatch(Failed.error());
                    else
                        Owner->Block(Failed.error());
                    co_return;
                }
            }
            const auto Activity = Owner->Transport_->Activity();
            if (!Activity)
            {
                Owner->Block({Prism::Fault::Code::InvalidArgument});
                co_return;
            }
            const auto Drained = co_await Activity->Drain();
            const bool PhysicallyRetired = Activity->IsRetired();
            if (!PhysicallyRetired)
            {
                const auto Failure = SelectDrainFailure(Drained);
                if (!Owner->CanDispatch())
                    Owner->BlockDispatch(Failure);
                else
                    Owner->Block(Failure);
                co_return;
            }
            if (!Drained)
                Owner->Failure_.Record(Drained.error());
            if (Owner->HasTerminalSessionFailure())
            {
                Owner->BlockTerminal(Owner->SessionState_->TerminalFailure.Load());
                co_return;
            }
            if (Owner->SessionState_ && Owner->SessionState_->Started.load(std::memory_order_acquire) &&
                !Owner->SessionState_->Drained.load(std::memory_order_acquire))
            {
                Owner->WaitForSessionDrain();
                if (Owner->SessionState_->Drained.load(std::memory_order_acquire) ||
                    Owner->HasTerminalSessionFailure() ||
                    Owner->SessionState_->Retryable.load(std::memory_order_acquire))
                {
                    Owner->RetryRequested_.store(true, std::memory_order_release);
                }
                co_return;
            }
            Owner->Completed_.store(true, std::memory_order_release);
        }
        catch (const std::system_error& Error)
        {
            const auto Failure = Prism::Fault::FromNative(Error.code());
            if (Owner->CanDispatch())
                Owner->Block(Failure);
            else
                Owner->BlockDispatch(Failure);
        }
        catch (...)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::IoError};
            if (Owner->CanDispatch())
                Owner->Block(Failure);
            else
                Owner->BlockDispatch(Failure);
        }
    }

    auto ConnectionDrain::ResumeSession(std::shared_ptr<ConnectionDrain> Owner)
        -> Net::awaitable<bool>
    {
        const auto State = Owner->SessionState_;
        const auto SessionOwner = State->SessionOwner.load(std::memory_order_acquire);
        if (!SessionOwner)
        {
            Owner->MarkSessionTerminalFailure({Prism::Fault::Code::Blocked});
            co_return false;
        }
        const auto Result = co_await SessionOwner->ContinueDrain();
        if (!SessionOwner->IsDrained())
        {
            if (SessionOwner->HasRetryableDrain())
            {
                State->Retryable.store(true, std::memory_order_release);
                Owner->Block(Result);
            }
            else
                Owner->MarkSessionTerminalFailure(Result);
            co_return false;
        }
        const auto Services = SessionOwner->Services();
        const auto Control = SessionOwner->Control();
        const auto Identity = Control->CurrentIdentity();
        if (Result.Failed())
        {
            std::expected<void, Prism::Fault::Failure> Delivered;
            try
            {
                Control->ReportError(Identity, Result);
                Delivered = co_await Control->AwaitDelivery();
            }
            catch (...)
            {
                Delivered = std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
            if (!Delivered)
            {
                Owner->MarkSessionTerminalFailure(Delivered.error());
                co_return false;
            }
        }
        State->Drained.store(true, std::memory_order_release);
        if (Services && Services->Traffic && Identity.SessionId.Value() != 0U)
        {
            const auto Traffic = co_await Prism::Foundation::RetireTraffic(Services->Traffic,
                Prism::Foundation::TrafficRetirement{
                    Prism::Foundation::SessionTrafficOwner{Identity.WorkerId, Identity.SessionId}});
            if (!Traffic)
            {
                Owner->Failure_.Record(Traffic.error());
                Control->ReportError(Identity, Traffic.error());
                const auto Delivered = co_await Control->AwaitDelivery();
                if (!Delivered)
                    Owner->Failure_.Record(Delivered.error());
            }
        }
        co_return true;
    }

    auto ConnectionDrain::Block(Prism::Fault::Failure Error) noexcept
        -> void
    {
        Failure_.Record(Error);
        Completed_.store(false, std::memory_order_release);
        Blocked_.store(true, std::memory_order_release);
        Started_.store(false, std::memory_order_release);
    }

    auto ConnectionDrain::BlockDispatch(Prism::Fault::Failure Error) noexcept
        -> void
    {
        DispatchUnavailable_.store(true, std::memory_order_release);
        Storage_->Retain(shared_from_this());
        Block(Error);
    }

    auto ConnectionDrain::BlockTerminal(Prism::Fault::Failure Error) noexcept
        -> void
    {
        RecordTerminalFailure(Error);
        Started_.store(false, std::memory_order_release);
    }

    auto ConnectionDrain::RecordTerminalFailure(Prism::Fault::Failure Error) noexcept
        -> void
    {
        Failure_.Record(Error);
        Completed_.store(false, std::memory_order_release);
        Blocked_.store(true, std::memory_order_release);
    }

    auto ConnectionDrain::WaitForSessionDrain() noexcept
        -> void
    {
        Completed_.store(false, std::memory_order_release);
        Started_.store(false, std::memory_order_release);
    }

    auto ConnectionDrain::OnDispatchDropped(const std::uint64_t Generation) noexcept
        -> void
    {
        if (Generation == DispatchGeneration_.load(std::memory_order_acquire) &&
            !Retired_.load(std::memory_order_acquire))
            BlockDispatch({Prism::Fault::Code::Blocked});
    }

    auto ConnectionDrain::OnDispatchCompleted(const std::uint64_t Generation,
        const std::exception_ptr& Error) noexcept
        -> void
    {
        if (Generation != DispatchGeneration_.load(std::memory_order_acquire) ||
            Retired_.load(std::memory_order_acquire))
            return;
        if (Error)
        {
            Block(Prism::Fault::FromException(Error, Prism::Fault::Code::IoError, Prism::Fault::Code::IoError));
            return;
        }
        if (!Completed_.load(std::memory_order_acquire))
        {
            if (RetryRequested_.exchange(false, std::memory_order_acq_rel))
                RequestRetirement();
            return;
        }
        if (SessionState_)
            SessionState_->ReleaseSession();
        Retired_.store(true, std::memory_order_release);
        if (Reservation_)
            Reservation_->Release();
        Storage_->Unretain(this);
    }
} // namespace Prism::Runtime::Detail
