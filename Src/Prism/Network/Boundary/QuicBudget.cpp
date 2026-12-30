/**
 * @file QuicBudget.cpp
 * @brief QUIC admission reservation 与计数实现。
 */
#include <Prism/Network/Boundary/QuicBudget.hpp>

#include <memory>
#include <utility>

namespace Prism::Boundary
{
    /** @brief 共享连接预约上限、活动数量及已接纳包计数。 */
    struct QuicBudget::State final
    {
        /**
         * @brief 保存共享连接预算的上限。
         * @param LimitsValue 按值接收的连接预算上限。
         */
        explicit State(QuicAdmissionBudgetLimits LimitsValue) : Limits(LimitsValue)
        {
        }

        /** @brief 创建时设置的连接预约上限。 */
        QuicAdmissionBudgetLimits Limits;
        /** @brief 已计数且尚未归还的活动连接预约数。 */
        alignas(64) std::atomic<std::size_t> ActiveConnections{0};
        /** @brief 已记录接纳的包累计数。 */
        alignas(64) std::atomic<std::size_t> AcceptedPackets{0};
    };

    QuicBudget::Reservation::Reservation(std::shared_ptr<QuicBudget::State> StateValue)
        : State_(std::move(StateValue))
    {
    }

    QuicBudget::Reservation::~Reservation()
    {
        auto Expected = ReservationState::Pending;
        if (ReservationState_.compare_exchange_strong(Expected, ReservationState::Released,
                std::memory_order_acq_rel, std::memory_order_acquire))
        {
            State_->ActiveConnections.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    auto QuicBudget::Reservation::RetainOwner() noexcept
        -> bool
    {
        auto Expected = ReservationState::Pending;
        return ReservationState_.compare_exchange_strong(Expected, ReservationState::Owned,
            std::memory_order_acq_rel, std::memory_order_acquire);
    }

    auto QuicBudget::Reservation::Complete() noexcept
        -> void
    {
        const auto Previous =
            ReservationState_.exchange(ReservationState::Released, std::memory_order_acq_rel);
        if (Previous != ReservationState::Released)
        {
            State_->ActiveConnections.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    auto QuicBudget::Reservation::RecordAcceptedPacket() noexcept
        -> void
    {
        State_->AcceptedPackets.fetch_add(1, std::memory_order_relaxed);
    }

    auto QuicBudget::Reservation::Count() noexcept
        -> void
    {
        ReservationState_.store(ReservationState::Pending, std::memory_order_release);
    }

    QuicBudget::QuicBudget(QuicAdmissionBudgetLimits Limits) : State_(std::make_shared<State>(Limits))
    {
    }

    auto QuicBudget::TryReserve()
        -> std::shared_ptr<Reservation>
    {
        auto Current = State_->ActiveConnections.load(std::memory_order_relaxed);
        while (Current < State_->Limits.MaxConnections)
        {
            auto Value = std::shared_ptr<Reservation>(new Reservation(State_));
            if (State_->ActiveConnections.compare_exchange_weak(Current, Current + 1U,
                    std::memory_order_acq_rel, std::memory_order_relaxed))
            {
                Value->Count();
                return Value;
            }
        }
        return {};
    }

    auto QuicBudget::ActiveConnections() const noexcept
        -> std::size_t
    {
        return State_->ActiveConnections.load(std::memory_order_acquire);
    }

    auto QuicBudget::AcceptedPackets() const noexcept
        -> std::size_t
    {
        return State_->AcceptedPackets.load(std::memory_order_relaxed);
    }

    auto QuicBudget::Limits() const noexcept
        -> QuicAdmissionBudgetLimits
    {
        return State_->Limits;
    }
} // namespace Prism::Boundary
