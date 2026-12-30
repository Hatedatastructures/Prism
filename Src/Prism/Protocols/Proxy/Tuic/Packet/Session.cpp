/**
 * @file Session.cpp
 * @brief TUIC 持久 UDP association 会话生命周期与排空入口。
 */
#include <Prism/Protocols/Proxy/Tuic/Detail/PacketState.hpp>

namespace Prism::Tuic
{
    DatagramSession::DatagramSession(Options Value) : State_(std::make_shared<State>(std::move(Value)))
    {
    }

    DatagramSession::~DatagramSession() = default;

    auto DatagramSession::Close() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State_->Retired.load(std::memory_order_acquire))
            return {};
        try
        {
            Net::post(State_->Config.Executor, [Self = State_] { Self->CloseOnExecutor(); });
            return {};
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
        }
    }

    auto DatagramSession::State::CloseOnExecutor() noexcept
        -> void
    {
        const auto Result = Stop();
        if (!Result)
            RecordFailure(Result.error());
    }

    auto DatagramSession::Dissociate(std::uint16_t Id) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State_->Retired.load(std::memory_order_acquire))
            return {};
        try
        {
            Net::post(State_->Config.Executor, [Self = State_, Id] { Self->DissociateOnExecutor(Id); });
            return {};
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
        }
    }

    auto DatagramSession::State::DissociateOnExecutor(std::uint16_t Id) noexcept
        -> void
    {
        const auto Found = Associations.find(Id);
        if (Found == Associations.end())
            return;
        const auto Value = Found->second;
        auto Result = StopAssociation(Value);
        if (!Result)
            RecordFailure(Result.error());
    }

    auto DatagramSession::Run()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        // Close 显式取消载体和 association；汇合必须持续到它们真正退出。
        co_await Net::dispatch(State_->Config.Executor, Net::use_awaitable);
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Self = State_;
        Self->RootRunning = true;
        std::exception_ptr Error;
        try
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_await (State::ReceivePackets(Self) && State::WaitAssociations(Self));
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::FromException(Error);
            if (!Self->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                Self->FatalFailure(Failure);
        }
        const auto Closed = Self->Stop();
        Self->FinishInput();
        auto Remaining = std::expected<void, Prism::Fault::Failure>{};
        std::exception_ptr CleanupError;
        try
        {
            co_await State::WaitAssociations(Self);
            Remaining = co_await State::DrainRemaining(Self);
        }
        catch (...)
        {
            CleanupError = std::current_exception();
        }
        Self->RootRunning = false;
        (void)Self->Notify(Self->RootStopped);
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        if (!Closed)
            Prism::Protocols::DatagramFailure::PreservePrimary(FirstFailure, Closed.error());
        if (CleanupError)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::FromException(std::move(CleanupError));
            Self->RecordFailure(Failure);
            Prism::Protocols::DatagramFailure::PreservePrimary(FirstFailure, Failure);
        }
        if (!Remaining)
            Prism::Protocols::DatagramFailure::PreservePrimary(FirstFailure, Remaining.error());
        if (Self->Fatal.Failed())
            Prism::Protocols::DatagramFailure::PreservePrimary(FirstFailure, Self->Fatal);
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramSession::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainOwned(State_);
    }

    namespace
    {
        template <typename StatePtr>
        [[nodiscard]] auto SealAndDrainDatagramActivity(const StatePtr& Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            const auto Activity = Self->Datagram->Activity();
            if (!Activity)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Activity->Seal();
            const auto Drained = co_await Activity->Drain();
            const auto ActivityRetired = Activity->IsRetired();
            if (!Drained &&
                !(ActivityRetired &&
                    Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Drained.error())))
            {
                Self->ControlsAccepted = false;
                if (!Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Drained.error()))
                    Self->RecordFailure(Drained.error());
                co_return std::unexpected(Drained.error());
            }
            if (!ActivityRetired)
            {
                Self->ControlsAccepted = false;
                Self->RecordFailure({Prism::Fault::Code::Blocked});
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
    } // namespace

    auto DatagramSession::DrainOwned(std::shared_ptr<State> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::dispatch(Self->Config.Executor, Net::use_awaitable);
        while (true)
        {
            if (!Self->DrainCompletion->Enter())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            bool Expected = false;
            if (Self->Draining.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                break;
            }
            Self->DrainCompletion->Leave();
            const auto Progress = co_await Self->DrainCompletion->Drain();
            if (!Progress)
                co_return std::unexpected(Progress.error());
        }

        /** @brief 在排空操作退出时解除运行标记并释放排空预约。 */
        struct DrainGuard final
        {
            explicit DrainGuard(State& Value) : Owner(Value)
            {
            }

            ~DrainGuard()
            {
                Owner.Draining.store(false, std::memory_order_release);
                Owner.DrainCompletion->Leave();
            }

            State& Owner;
        } Guard(*Self);

        if (Self->Retired.load(std::memory_order_acquire))
        {
            if (Self->Reported.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
        // 只用本轮投递后的关闭失败唤醒调用方，先前失败的子任务本轮可能已经关闭。
        const auto Before = Self->CancellationFailures.load(std::memory_order_acquire);
        const auto Closed = Self->Stop();
        if (!Closed && !Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Closed.error()))
        {
            Self->RecordFailure(Closed.error());
            co_return std::unexpected(Closed.error());
        }
        if (!Closed && !Self->ControlsAccepted)
            co_return std::unexpected(Closed.error());
        while (Self->RootRunning)
        {
            const auto WakeFailure = Self->ObserveCancellationWakeFailure();
            if (WakeFailure.Failed())
                co_return std::unexpected(WakeFailure);
            if (Self->CancellationFailures.load(std::memory_order_acquire) != Before &&
                Self->HasCancellationRetry())
            {
                const auto Retried = Self->Stop();
                if (!Retried && !Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Retried.error()))
                    Self->RecordFailure(Retried.error());
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            boost::system::error_code Error;
            co_await Self->RootStopped.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                const auto Wake = Self->ObserveCancellationWakeFailure();
                if (Wake.Failed())
                {
                    co_return std::unexpected(Wake);
                }
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        std::exception_ptr Error;
        try
        {
            co_await State::WaitAssociations(Self);
            const auto Remaining = co_await State::DrainRemaining(Self);
            if (!Remaining)
            {
                if (!Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Remaining.error()))
                    Self->RecordFailure(Remaining.error());
                co_return std::unexpected(Remaining.error());
            }
            const auto ActivityDrained = co_await SealAndDrainDatagramActivity(Self);
            if (!ActivityDrained)
                co_return std::unexpected(ActivityDrained.error());
            co_await Net::dispatch(Self->Config.Executor, Net::use_awaitable);
            const auto Reported = Self->CompleteReport();
            if (!Reported)
                co_return std::unexpected(Reported.error());
            if (Self->CloseFailure)
                co_return std::unexpected(*Self->CloseFailure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        catch (...)
        {
            Self->ControlsAccepted = false;
            Error = std::current_exception();
        }
        const auto Failure = Prism::Protocols::DatagramFailure::FromException(std::move(Error));
        Self->RecordFailure(Failure);
        co_return std::unexpected(Failure);
    }

    auto DatagramSession::IsRetired() const noexcept
        -> bool
    {
        return State_->Retired.load(std::memory_order_acquire);
    }
} // namespace Prism::Tuic
