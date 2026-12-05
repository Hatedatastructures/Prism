/**
 * @file BytePool.cpp
 * @brief 分段增长字节池的准入实现。
 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Memory/BytePool/State.hpp>

#include <memory>
#include <utility>

namespace Prism::Memory
{
    BytePool::BytePool(const BytePoolOptions Options)
        : State_(std::make_shared<Detail::ByteState>(Options))
    {
    }

    OwnedBytes::~OwnedBytes() noexcept
    {
        Release();
    }

    OwnedBytes::OwnedBytes(OwnedBytes&& Other) noexcept
        : State_(std::move(Other.State_)), Index_(std::exchange(Other.Index_, 0)),
          Size_(std::exchange(Other.Size_, 0)), Offset_(std::exchange(Other.Offset_, 0)),
          Capacity_(std::exchange(Other.Capacity_, 0)), CompactMask_(std::exchange(Other.CompactMask_, 0))
    {
    }

    auto OwnedBytes::operator=(OwnedBytes&& Other) noexcept
        -> OwnedBytes&
    {
        if (this != &Other)
        {
            Release();
            State_ = std::move(Other.State_);
            Index_ = std::exchange(Other.Index_, 0);
            Size_ = std::exchange(Other.Size_, 0);
            Offset_ = std::exchange(Other.Offset_, 0);
            Capacity_ = std::exchange(Other.Capacity_, 0);
            CompactMask_ = std::exchange(Other.CompactMask_, 0);
        }
        return *this;
    }

    auto OwnedBytes::Resize(const std::size_t Size) noexcept
        -> std::expected<void, Fault::Failure>
    {
        if (Size > Capacity())
        {
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg, {}});
        }
        Size_ = Size;
        return {};
    }

    auto OwnedBytes::Release() noexcept
        -> void
    {
        if (State_)
        {
            if (CompactMask_ != 0)
                State_->ReleaseCompact(Index_, CompactMask_);
            else
                State_->Release(Index_);
            State_.reset();
        }
        Index_ = 0;
        Size_ = 0;
        Offset_ = 0;
        Capacity_ = 0;
        CompactMask_ = 0;
    }

    OwnedBytes::OwnedBytes(std::shared_ptr<Detail::ByteState> State, const std::size_t Index) noexcept
        : State_(std::move(State)), Index_(Index), Capacity_(State_->BlockSize())
    {
    }

    OwnedBytes::OwnedBytes(std::shared_ptr<Detail::ByteState> State,
                           const Detail::ByteState::CompactReservation Reservation) noexcept
        : State_(std::move(State)), Index_(Reservation.Index), Offset_(Reservation.Offset),
          Capacity_(Reservation.Capacity), CompactMask_(Reservation.Mask)
    {
    }

    auto BytePool::TryAcquire(const std::size_t Size) noexcept
        -> std::expected<OwnedBytes, Fault::Failure>
    {
        if (Size > BlockSize())
        {
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg, {}});
        }
        const auto Index = State_->TryReserve();
        if (!Index)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
        }
        OwnedBytes Result(State_, *Index);
        Result.Size_ = Size;
        return Result;
    }

    auto BytePool::TryAcquireCompact(const std::size_t Size) noexcept
        -> std::expected<OwnedBytes, Fault::Failure>
    {
        if (Size > BlockSize())
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg, {}});
        const auto Reservation = State_->TryReserveCompact(Size);
        if (!Reservation)
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
        OwnedBytes Result(State_, *Reservation);
        Result.Size_ = Size;
        return Result;
    }
} // namespace Prism::Memory
