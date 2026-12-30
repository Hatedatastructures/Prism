/**
 * @file RootReg.cpp
 * @brief Mux root 注册表、嵌套工厂与根绑定排空实现。
 */
#include <Prism/Protocols/Multiplex/Root/Registry.hpp>
#include <Prism/Protocols/Multiplex/Root/Session.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Mux::Detail
{
    RootReg::Registration::Registration(std::atomic_uint64_t& Value) noexcept : Gate(Value)
    {
        auto Current = Gate.load(std::memory_order_acquire);
        while (!(Current & ClosedMask))
        {
            if ((Current & RegistrationMask) == RegistrationMask)
                return;
            if (Gate.compare_exchange_weak(Current, Current + 1U, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                Active = true;
                return;
            }
        }
    }

    RootReg::Registration::Registration(Registration&& Other) noexcept
        : Gate(Other.Gate), Active(std::exchange(Other.Active, false))
    {
    }

    RootReg::Registration::~Registration()
    {
        if (Active)
            Gate.fetch_sub(1U, std::memory_order_release);
    }

    RootReg::Registration::operator bool() const noexcept
    {
        return Active;
    }

    auto RootReg::State::Retire(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        (void)HistoricalFailure.TrySet(Failure);
        CollectRetired();
    }

    auto RootReg::State::CollectRetired() noexcept
        -> void
    {
        for (;;)
        {
            std::shared_ptr<RootRegistryNode> Previous;
            auto Current = Head.load(std::memory_order_acquire);
            bool Retry = false;
            while (Current)
            {
                const auto Next = Current->Next.load(std::memory_order_acquire);
                if (Current->Owner && Current->Owner->IsRetired())
                {
                    auto Expected = Current;
                    bool Removed = false;
                    if (Previous)
                        Removed = Previous->Next.compare_exchange_weak(Expected, Next,
                            std::memory_order_acq_rel, std::memory_order_acquire);
                    else
                        Removed = Head.compare_exchange_weak(Expected, Next, std::memory_order_acq_rel,
                            std::memory_order_acquire);
                    if (!Removed)
                    {
                        Retry = true;
                        break;
                    }
                    Current = Next;
                    continue;
                }
                Previous = Current;
                Current = Next;
            }
            if (!Retry)
                return;
        }
    }

    RootReg::PendingRootOwner::PendingRootOwner(std::shared_ptr<RootRegistryNode> Value) noexcept
        : Node(std::move(Value))
    {
    }

    RootReg::PendingRootOwner::~PendingRootOwner()
    {
        if (!Published)
            Node->Owner.reset();
    }

    [[nodiscard]] auto RootReg::FailureFromException(std::exception_ptr Failure) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Failure), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }

    RootReg::RootReg() : State_(std::make_shared<State>())
    {
    }

    [[nodiscard]] auto RootReg::BeginRegistration()
        -> std::optional<Registration>
    {
        Registration InFlight(State_->RegistrationGate);
        if (!InFlight)
            return {};
        return std::optional<Registration>{std::move(InFlight)};
    }

    [[nodiscard]] auto RootReg::Register(const Registration& Ticket, const std::shared_ptr<RootSession>& Root)
        -> bool
    {
        if (!Ticket.Active || &Ticket.Gate != &State_->RegistrationGate || !Root)
            return false;
        const auto Node = Root->RegistrationNode_;
        if (!Node)
            return false;
        bool Unregistered = false;
        if (!Node->Registered.compare_exchange_strong(Unregistered, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            return false;

        PendingRootOwner OwnerGuard(Node);
        Root->SetRetirementOwner(State_);
        Node->Owner = Root;
        auto Current = State_->Head.load(std::memory_order_acquire);
        do
        {
            Node->Next.store(Current, std::memory_order_release);
        }
        while (!State_->Head.compare_exchange_weak(Current, Node, std::memory_order_acq_rel,
            std::memory_order_acquire));
        OwnerGuard.Published = true;
        Root->RegistrationNode_.reset();

        const auto Closed = IsClosed();
        if (Closed)
            Root->Close();
        return true;
    }

    auto RootReg::Close() noexcept
        -> void
    {
        State_->RegistrationGate.fetch_or(ClosedMask, std::memory_order_acq_rel);
        for (auto Node = State_->Head.load(std::memory_order_acquire); Node;
            Node = Node->Next.load(std::memory_order_acquire))
        {
            const auto Owner = Node->Owner;
            if (!Owner || Owner->IsRetired())
                continue;
            if (Owner->WasStarted() && !Owner->IsStopping())
            {
                (void)State_->AttemptCancellation.TrySet(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                Owner->Cancel();
            }
            else
            {
                Owner->Close();
            }
        }
    }

    auto RootReg::CloseForDrain() noexcept
        -> void
    {
        State_->RegistrationGate.fetch_or(ClosedMask, std::memory_order_acq_rel);
        for (auto Node = State_->Head.load(std::memory_order_acquire); Node;
            Node = Node->Next.load(std::memory_order_acquire))
        {
            const auto Owner = Node->Owner;
            if (Owner && !Owner->IsRetired())
                Owner->Close();
        }
    }

    [[nodiscard]] auto RootReg::IsClosed() const noexcept
        -> bool
    {
        return (State_->RegistrationGate.load(std::memory_order_acquire) & ClosedMask) != 0U;
    }

    [[nodiscard]] auto RootReg::IsRetired() const noexcept
        -> bool
    {
        const auto Gate = State_->RegistrationGate.load(std::memory_order_acquire);
        return (Gate & ClosedMask) != 0U && (Gate & RegistrationMask) == 0U &&
            !State_->Head.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto RootReg::DrainFailure() const noexcept
        -> Prism::Fault::Failure
    {
        return State_->HistoricalFailure.Load();
    }

    [[nodiscard]] auto RootReg::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        CloseForDrain();
        auto AttemptCancellation = std::optional<Prism::Fault::Failure>{};
        const auto Gate = State_->RegistrationGate.load(std::memory_order_acquire);
        if ((Gate & RegistrationMask) != 0U)
        {
            const auto Failure = State_->HistoricalFailure.Load();
            if (Failure.Failed())
                co_return std::unexpected(Failure);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Snapshot = State_->Head.load(std::memory_order_acquire);
        for (auto Node = Snapshot; Node;)
        {
            const auto Next = Node->Next.load(std::memory_order_acquire);
            if (Node->Owner)
            {
                try
                {
                    const auto Result = co_await Node->Owner->Drain();
                    const auto Durable = Node->Owner->HistoricalFailure();
                    if (Durable.Failed())
                        (void)State_->HistoricalFailure.TrySet(Durable);
                    else if (!Result)
                    {
                        if (Result.error().Code == Prism::Fault::Code::Canceled)
                        {
                            if (!AttemptCancellation)
                                AttemptCancellation = Result.error();
                        }
                        else
                        {
                            (void)State_->HistoricalFailure.TrySet(Result.error());
                        }
                    }
                }
                catch (...)
                {
                    (void)State_->HistoricalFailure.TrySet(FailureFromException(std::current_exception()));
                }
            }
            Node = Next;
        }
        State_->CollectRetired();
        const auto Failure = State_->HistoricalFailure.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        if (!IsRetired())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (AttemptCancellation)
            co_return std::unexpected(*AttemptCancellation);
        const auto Cancellation = State_->AttemptCancellation.Load();
        if (Cancellation.Failed())
            co_return std::unexpected(Cancellation);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Mux::Detail

namespace Prism::Mux
{
    [[nodiscard]] auto NestedRootFactory::Create(Prism::Contract::MuxRootTicket& Request)
        -> std::expected<std::shared_ptr<Prism::Contract::MuxSession>, Prism::Fault::Failure>
    {
        if (!Options_.Services.Egress || !Options_.GenerationUseState ||
            Request.GenerationUseState() != Options_.GenerationUseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Created = Detail::RootSession::Create(Request, Options_);
        if (!Created)
            return std::unexpected(Created.error());
        return std::static_pointer_cast<Prism::Contract::MuxSession>(std::move(*Created));
    }

    [[nodiscard]] auto RootBind::Create(Prism::Contract::MuxRootTicket Request)
        -> std::expected<RootCreateResult, Prism::Fault::Failure>
    {
        // 仅持有本 registry 的活动登记票据时才能创建并发布 root；否则由 Request 原 owner 退休。
        auto Registration = Roots_.BeginRegistration();
        if (!Registration)
        {
            // 不向已封止目录迟到发布 root；Request 析构将资源交还既有退休 owner。
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

        const auto Options = Options_.load(std::memory_order_acquire);
        if (!Options || !Options->Services.Egress || !Options->GenerationUseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (Request.GenerationUseState() != Options->GenerationUseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        auto Created = Detail::RootSession::Create(Request, *Options);
        if (!Created)
            return std::unexpected(Created.error());
        if (!Roots_.Register(*Registration, *Created))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

        auto Plane = Request.TakePlane();
        Request.Transfer();
        return RootCreateResult{std::static_pointer_cast<Prism::Contract::MuxSession>(std::move(*Created)),
            std::move(Plane)};
    }

    [[nodiscard]] auto RootBind::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Result = co_await Roots_.Drain();
        if (Roots_.IsRetired())
            Options_.store({}, std::memory_order_release);
        if (!Result)
            co_return std::unexpected(Result.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Mux
