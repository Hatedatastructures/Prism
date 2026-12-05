/** @file Mailbox.cpp @brief 固定容量 MPSC mailbox 的顺序提交与回收。 */
#include <Prism/Runtime/Detail/Mailbox.hpp>

#include <utility>

namespace Prism::Runtime::Detail
{
    namespace
    {
        /**
         * @brief 将 mailbox 容量限制为至少一个槽位。
         * @param Capacity 请求的槽位数。
         * @return 非零时返回原值，否则返回一。
         */
        [[nodiscard]] auto ResolveCapacity(const std::size_t Capacity) noexcept
            -> std::size_t
        {
            if (Capacity == 0)
            {
                return 1;
            }
            return Capacity;
        }
    } // namespace

    Mailbox::Mailbox() : Mailbox(Options{})
    {
    }

    Mailbox::Mailbox(Options Value)
        : Capacity_(ResolveCapacity(Value.Capacity)), Generation_(Value.Generation),
          Publication_(std::move(Value.Publication)), Slots_(std::make_unique<Slot[]>(Capacity_))
    {
    }

    Mailbox::~Mailbox() noexcept = default;

    auto Mailbox::Post(const Prism::GenerationId Generation, Command CommandValue) noexcept
        -> WorkerDispatchResult
    {
        return TryPost(Generation, std::move(CommandValue)).Result;
    }

    auto Mailbox::TryPost(const Prism::GenerationId Generation, Command CommandValue) noexcept
        -> PostOutcome
    {
        auto Reserved = ReservePost(Generation);
        if (!Reserved)
            return PostOutcome{Reserved.error(), false};
        return PublishReserved(*Reserved, std::move(CommandValue));
    }

    auto Mailbox::ReservePost(const Prism::GenerationId Generation) noexcept
        -> std::expected<Reservation, WorkerDispatchResult>
    {
        if (Closed_.load(std::memory_order_acquire))
            return std::unexpected(WorkerDispatchResult::Closed);
        bool AcceptedGeneration;
        if (Publication_)
        {
            AcceptedGeneration = Publication_->Contains(Generation);
        }
        else
        {
            AcceptedGeneration = Generation == Generation_;
        }
        if (!AcceptedGeneration)
            return std::unexpected(WorkerDispatchResult::GenerationRejected);
        auto Position = std::size_t{0};
        for (;;)
        {
            const auto Head = Head_.load(std::memory_order_acquire);
            Position = Tail_.load(std::memory_order_acquire);
            if (Position < Head)
                Position = Head;
            if (Position - Head >= Capacity_)
                return std::unexpected(WorkerDispatchResult::Full);
            if (Tail_.compare_exchange_weak(Position, Position + 1, std::memory_order_acq_rel,
                                            std::memory_order_relaxed))
                break;
        }
        return Reservation{Position};
    }

    auto Mailbox::PublishReserved(const Reservation Reserved, Command CommandValue) noexcept
        -> PostOutcome
    {
        auto& SlotValue = Slots_[Reserved.Position % Capacity_];
        auto Result = WorkerDispatchResult::Closed;
        if (Closed_.load(std::memory_order_acquire))
            SlotValue.Value = {};
        else
        {
            SlotValue.Value = std::move(CommandValue);
            Result = WorkerDispatchResult::Accepted;
        }
        SlotValue.Sequence.store(Reserved.Position + 1, std::memory_order_release);
        return PostOutcome{Result, true};
    }

    auto Mailbox::TryReceive(Command& CommandValue) noexcept
        -> bool
    {
        const auto Position = Head_.load(std::memory_order_relaxed);
        auto& SlotValue = Slots_[Position % Capacity_];
        if (SlotValue.Sequence.load(std::memory_order_acquire) != Position + 1)
            return false;
        CommandValue = std::move(SlotValue.Value);
        SlotValue.Value = {};
        SlotValue.Sequence.store(Position + Capacity_, std::memory_order_release);
        Head_.store(Position + 1, std::memory_order_release);
        return true;
    }

    auto Mailbox::HasPublished() const noexcept
        -> bool
    {
        const auto Position = Head_.load(std::memory_order_acquire);
        return Slots_[Position % Capacity_].Sequence.load(std::memory_order_acquire) == Position + 1;
    }

    auto Mailbox::Close() noexcept
        -> void
    {
        Closed_.store(true, std::memory_order_release);
    }

    auto Mailbox::IsClosed() const noexcept
        -> bool
    {
        return Closed_.load(std::memory_order_acquire);
    }

    auto Mailbox::Capacity() const noexcept
        -> std::size_t
    {
        return Capacity_;
    }

    auto Mailbox::Size() const noexcept
        -> std::size_t
    {
        const auto Tail = Tail_.load(std::memory_order_acquire);
        const auto Head = Head_.load(std::memory_order_acquire);
        if (Tail >= Head)
        {
            return Tail - Head;
        }
        return 0;
    }

    auto Mailbox::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (Publication_)
            if (const auto Current = Publication_->Current())
                return Current->Id();
        return Generation_;
    }
} // namespace Prism::Runtime::Detail
