/** @file InboundAdm.cpp @brief 入站准入与失败资源退休实现。 */
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include "Detail/AdmitState.hpp"

#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <exception>
#include <utility>

namespace Prism::Contract
{
    InboundAdm::InboundAdm(InboundAdm&& Other) noexcept : State_(std::move(Other.State_))
    {
    }

    auto InboundAdm::operator=(InboundAdm&& Other) noexcept
        -> InboundAdm&
    {
        if (this != &Other)
        {
            Abandon();
            State_ = std::move(Other.State_);
        }
        return *this;
    }

    InboundAdm::~InboundAdm() noexcept
    {
        Abandon();
    }

    auto InboundAdm::Prepare(Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<InboundAdm::PrepareResult>
    {
        if (!Inbound)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        Prism::Fault::Failure Failure;
        std::shared_ptr<RetirementState> Owner;
        try
        {
            const auto Executor = Inbound->Executor();
            auto Context = Prism::Executor::IoCtxOwner::Find(Executor);
            auto Storage = Prism::Executor::IoCtxOwner::Storage(Executor);
            auto Reclaimer = Prism::Executor::ExecReaper::Create(Net::make_strand(Executor));
            Owner = std::make_shared<RetirementState>(
                Inbound,
                AdmitEnv{std::move(Context), std::move(Storage), std::move(Reclaimer)});
        }
        catch (...)
        {
            Failure = FailureFromException(std::current_exception());
        }

        if (Owner)
        {
            co_return InboundAdm(std::move(Owner));
        }

        // Prepare 先于协议 I/O 与子资源所有者创建；票据分配失败时，由载体预建的
        // ControlOwner 和 Activity 负责关闭与排空这一条入站资源，不再依赖新分配。
        const auto Cleanup = co_await RetireUnreserved(Inbound);
        // 保留准入拒绝的完整首因；未完成的清理由 ControlOwner/IoActivity 保留，
        // 不将另一条清理失败拼入本次 Failure.Native。
        PreserveFailure(Failure, Cleanup.Error);
        co_return std::unexpected(Failure);
    }

    auto InboundAdm::Admit(ProtocolDataPlane Plane)
        -> Net::awaitable<InboundAdm::Outcome>
    {
        if (!State_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        auto Failure = Validate(Plane);
        if (!Failure.Failed())
        {
            State_->Transfer();
            co_return Plane;
        }

        State_->Attach(std::move(Plane));
        Failure = co_await State_->Retire(Failure);
        co_return std::unexpected(Failure);
    }

    auto InboundAdm::Reject(Prism::Fault::Failure Failure)
        -> Net::awaitable<InboundAdm::Outcome>
    {
        if (!State_)
        {
            if (Failure.Failed())
            {
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (!Failure.Failed())
        {
            Failure = {Prism::Fault::Code::InvalidArgument};
        }
        Failure = co_await Retire(Failure);
        co_return std::unexpected(Failure);
    }

    auto InboundAdm::Reject(ProtocolDataPlane Plane, Prism::Fault::Failure Failure)
        -> Net::awaitable<InboundAdm::Outcome>
    {
        if (!State_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (!Failure.Failed())
        {
            Failure = {Prism::Fault::Code::InvalidArgument};
        }
        State_->Attach(std::move(Plane));
        Failure = co_await Retire(Failure);
        co_return std::unexpected(Failure);
    }

    auto InboundAdm::Retire(Prism::Fault::Failure Failure)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Failure.Failed())
        {
            Failure = {Prism::Fault::Code::InvalidArgument};
        }
        if (!State_)
        {
            co_return Failure;
        }
        co_return co_await State_->Retire(Failure);
    }

    auto InboundAdm::Release() noexcept
        -> void
    {
        if (State_)
        {
            State_->Transfer();
        }
        State_.reset();
    }

    auto InboundAdm::Track(const Prism::SharedIoCarrier& Transport)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!State_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return State_->Track(Transport);
    }

    auto InboundAdm::RootCreateOwner() const noexcept
        -> std::shared_ptr<MuxRootCreateOwner>
    {
        return State_;
    }

    auto InboundAdm::ExceptionFailure(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return FailureFromException(std::move(Exception));
    }

    InboundAdm::InboundAdm(std::shared_ptr<RetirementState> State) : State_(std::move(State))
    {
    }

    auto InboundAdm::RetireUnreserved(const Prism::SharedIoCarrier& Inbound)
        -> Net::awaitable<AdmissionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        bool CancelAttempted = false;
        bool CloseAttempted = false;
        co_return co_await RetireAdmissionTransport(Inbound, CancelAttempted, CloseAttempted);
    }

    auto InboundAdm::PreserveFailure(Prism::Fault::Failure& Primary,
                                           const Prism::Fault::Failure& Secondary) noexcept
        -> void
    {
        PreserveAdmissionFailure(Primary, Secondary);
    }

    auto InboundAdm::FailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return AdmissionFailureFromException(std::move(Exception));
    }

    auto InboundAdm::Abandon() noexcept
        -> void
    {
        if (!State_ || State_->IsRetired())
        {
            State_.reset();
            return;
        }
        State_->Storage_->Retain(State_);
        State_->RequestRetirement();
        State_.reset();
    }
} // namespace Prism::Contract
