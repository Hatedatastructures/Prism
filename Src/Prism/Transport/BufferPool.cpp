/** @file BufferPool.cpp @brief 从共享字节预算借用的 worker 本地分片与租约。 */
#include <Prism/Transport/BufferPool.hpp>

#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <bit>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <new>
#include <optional>
#include <utility>

namespace Prism::Transport
{
    namespace Net = boost::asio;
}

namespace Prism::Transport::Detail
{
    struct BufferBlock final
    {
        explicit BufferBlock(Prism::Memory::OwnedBytes&& Value) noexcept : Storage(std::move(Value))
        {
        }

        Prism::Memory::OwnedBytes Storage;
        BufferBlock* Previous{nullptr};
        BufferBlock* Next{nullptr};
        BufferBlock* PartialPrevious{nullptr};
        BufferBlock* PartialNext{nullptr};
        BufferBlock* UnusedNext{nullptr};
        unsigned Used{0};
        bool IsPartial{false};
    };

    struct BufferPoolState final : std::enable_shared_from_this<BufferPoolState>
    {
        BufferPoolState(std::shared_ptr<Prism::Memory::BytePool> Value, Net::any_io_executor Executor)
            : Backing(std::move(Value))
        {
            if (Executor)
                IdleTrim.emplace(std::move(Executor));
        }

        ~BufferPoolState() noexcept;

        [[nodiscard]] auto TakeUnused() noexcept -> BufferBlock*;
        [[nodiscard]] auto FindPartial() const noexcept -> BufferBlock*;
        [[nodiscard]] auto AddBlock() noexcept -> std::expected<BufferBlock*, Prism::Fault::Failure>;
        auto LinkPartial(BufferBlock& Block) noexcept -> void;
        auto UnlinkPartial(BufferBlock& Block) noexcept -> void;
        auto RemoveBlock(BufferBlock& Block) noexcept -> void;
        auto Release(BufferBlock& Block, unsigned Mask) noexcept -> void;
        auto CancelTrim() noexcept -> void;
        auto ScheduleTrim() noexcept -> void;
        [[nodiscard]] auto ShouldTrimExcess() const noexcept -> bool;
        auto TrimExcess() noexcept -> void;
        auto Trim() noexcept -> void;

        std::shared_ptr<Prism::Memory::BytePool> Backing;
        std::optional<Net::steady_timer> IdleTrim;
        BufferBlock* Blocks{nullptr};
        BufferBlock* PartialBlocks{nullptr};
        BufferBlock* UnusedBlocks{nullptr};
        std::size_t CapacityBytes{0};
        std::size_t ActiveLeases{0};
        std::uint64_t TrimGeneration{0};
        bool TrimScheduled{false};
    };

    BufferPoolState::~BufferPoolState() noexcept
    {
        assert(ActiveLeases == 0);
        Trim();
        assert(Blocks == nullptr);
        while (Blocks)
            RemoveBlock(*Blocks);
    }

    auto BufferPoolState::TakeUnused() noexcept -> BufferBlock*
    {
        auto* Block = UnusedBlocks;
        if (Block)
        {
            assert(Block->Used == 0U && !Block->IsPartial);
            UnusedBlocks = Block->UnusedNext;
            Block->UnusedNext = nullptr;
        }
        return Block;
    }

    auto BufferPoolState::FindPartial() const noexcept -> BufferBlock*
    {
        return PartialBlocks;
    }

    auto BufferPoolState::LinkPartial(BufferBlock& Block) noexcept -> void
    {
        assert(!Block.IsPartial && Block.Used != 0U && Block.Used != 0x0fU);
        Block.PartialNext = PartialBlocks;
        if (PartialBlocks)
            PartialBlocks->PartialPrevious = &Block;
        PartialBlocks = &Block;
        Block.IsPartial = true;
    }

    auto BufferPoolState::UnlinkPartial(BufferBlock& Block) noexcept -> void
    {
        if (!Block.IsPartial)
            return;
        if (Block.PartialPrevious)
            Block.PartialPrevious->PartialNext = Block.PartialNext;
        else
            PartialBlocks = Block.PartialNext;
        if (Block.PartialNext)
            Block.PartialNext->PartialPrevious = Block.PartialPrevious;
        Block.PartialPrevious = nullptr;
        Block.PartialNext = nullptr;
        Block.IsPartial = false;
    }

    auto BufferPoolState::AddBlock() noexcept -> std::expected<BufferBlock*, Prism::Fault::Failure>
    {
        if (!Backing)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        auto Storage = Backing->TryAcquire(BufferPool::BlockSize);
        if (!Storage)
            return std::unexpected(Storage.error());
        auto* Block = new (std::nothrow) BufferBlock(std::move(*Storage));
        if (!Block)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        Block->Next = Blocks;
        if (Blocks)
            Blocks->Previous = Block;
        Blocks = Block;
        CapacityBytes += Block->Storage.Capacity();
        return Block;
    }

    auto BufferPoolState::RemoveBlock(BufferBlock& Block) noexcept -> void
    {
        assert(Block.Used == 0 && !Block.IsPartial);
        if (Block.Previous)
            Block.Previous->Next = Block.Next;
        else
            Blocks = Block.Next;
        if (Block.Next)
            Block.Next->Previous = Block.Previous;
        CapacityBytes -= Block.Storage.Capacity();
        delete &Block;
    }

    auto BufferPoolState::Release(BufferBlock& Block, const unsigned Mask) noexcept -> void
    {
        assert((Block.Used & Mask) == Mask && ActiveLeases != 0);
        const bool WasFull = Block.Used == 0x0fU;
        Block.Used &= ~Mask;
        --ActiveLeases;
        if (Block.Used == 0)
        {
            UnlinkPartial(Block);
            if (IdleTrim)
            {
                Block.UnusedNext = UnusedBlocks;
                UnusedBlocks = &Block;
                if (ShouldTrimExcess())
                    TrimExcess();
                ScheduleTrim();
            }
            else
                RemoveBlock(Block);
        }
        else if (WasFull)
            LinkPartial(Block);
    }

    auto BufferPoolState::CancelTrim() noexcept -> void
    {
        if (!TrimScheduled)
            return;
        ++TrimGeneration;
        TrimScheduled = false;
        if (IdleTrim)
            (void)IdleTrim->cancel();
    }

    auto BufferPoolState::ScheduleTrim() noexcept -> void
    {
        if (!IdleTrim || TrimScheduled || ActiveLeases != 0U)
            return;
        TrimScheduled = true;
        const auto Generation = ++TrimGeneration;
        try
        {
            IdleTrim->expires_after(std::chrono::seconds(5));
            IdleTrim->async_wait(
                [Weak = weak_from_this(), Generation](const boost::system::error_code Error)
                {
                    if (Error)
                        return;
                    const auto Owner = Weak.lock();
                    if (!Owner || Owner->TrimGeneration != Generation || Owner->ActiveLeases != 0U)
                        return;
                    Owner->TrimScheduled = false;
                    Owner->Trim();
                });
        }
        catch (...)
        {
            TrimScheduled = false;
        }
    }

    auto BufferPoolState::ShouldTrimExcess() const noexcept -> bool
    {
        return UnusedBlocks && UnusedBlocks->UnusedNext &&
            (ActiveLeases == 0U || (Backing && Backing->UsedBytes() >= Backing->LimitBytes()));
    }

    auto BufferPoolState::TrimExcess() noexcept -> void
    {
        auto* Warm = TakeUnused();
        Trim();
        UnusedBlocks = Warm;
    }

    auto BufferPoolState::Trim() noexcept -> void
    {
        while (auto* Block = TakeUnused())
            RemoveBlock(*Block);
    }
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    BufferLease::BufferLease(std::shared_ptr<Detail::BufferPoolState> State, Detail::BufferBlock& Block,
        const unsigned Mask) noexcept
        : State_(std::move(State)), Block_(&Block),
          Offset_(Mask == 0x0fU ? 0 : std::countr_zero(Mask) * BufferPool::SmallSize),
          Length_(Mask == 0x0fU ? BufferPool::BlockSize : BufferPool::SmallSize), Mask_(Mask)
    {
    }

    BufferLease::BufferLease(BufferLease&& Other) noexcept
        : State_(std::move(Other.State_)), Block_(std::exchange(Other.Block_, nullptr)),
          Offset_(Other.Offset_), Length_(Other.Length_), Mask_(Other.Mask_)
    {
    }

    auto BufferLease::operator=(BufferLease&& Other) noexcept -> BufferLease&
    {
        if (this != &Other)
        {
            Release();
            State_ = std::move(Other.State_);
            Block_ = std::exchange(Other.Block_, nullptr);
            Offset_ = Other.Offset_;
            Length_ = Other.Length_;
            Mask_ = Other.Mask_;
        }
        return *this;
    }

    BufferLease::~BufferLease()
    {
        Release();
    }

    auto BufferLease::Release() noexcept -> void
    {
        if (!State_)
            return;
        auto State = std::move(State_);
        auto* Block = std::exchange(Block_, nullptr);
        State->Release(*Block, Mask_);
    }

    auto BufferLease::Bytes() noexcept -> std::span<std::byte>
    {
        return State_ ? Block_->Storage.WritableBytes().subspan(Offset_, Length_) : std::span<std::byte>{};
    }

    auto BufferLease::Bytes() const noexcept -> std::span<const std::byte>
    {
        return State_ ? Block_->Storage.Bytes().subspan(Offset_, Length_) : std::span<const std::byte>{};
    }

    BufferPool::BufferPool(std::shared_ptr<Prism::Memory::BytePool> Backing, Net::any_io_executor Executor)
        : State_(std::make_shared<Detail::BufferPoolState>(std::move(Backing), std::move(Executor)))
    {
    }

    BufferPool::~BufferPool() = default;

    auto BufferPool::Acquire(const SizeClass Size) noexcept
        -> std::expected<BufferLease, Prism::Fault::Failure>
    {
        if (Size != SizeClass::Small && Size != SizeClass::Block)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        State_->CancelTrim();
        auto* Block = Size == SizeClass::Small ? State_->FindPartial() : nullptr;
        if (!Block)
            Block = State_->TakeUnused();
        if (!Block)
        {
            const auto Added = State_->AddBlock();
            if (!Added)
                return std::unexpected(Added.error());
            Block = *Added;
        }
        unsigned Mask = 0x0fU;
        if (Size == SizeClass::Small)
        {
            Mask = 1U;
            while ((Block->Used & Mask) != 0U)
                Mask <<= 1U;
        }
        const bool WasEmpty = Block->Used == 0;
        Block->Used |= Mask;
        if (Size == SizeClass::Small)
        {
            if (Block->Used == 0x0fU)
                State_->UnlinkPartial(*Block);
            else if (WasEmpty)
                State_->LinkPartial(*Block);
        }
        ++State_->ActiveLeases;
        return BufferLease(State_, *Block, Mask);
    }

    auto BufferPool::Trim() noexcept -> void
    {
        State_->CancelTrim();
        State_->Trim();
    }

    auto BufferPool::CapacityBytes() const noexcept -> std::size_t
    {
        return State_->CapacityBytes;
    }

    auto BufferPool::ActiveLeases() const noexcept -> std::size_t
    {
        return State_->ActiveLeases;
    }

    auto BufferPool::HasBlockHeadroom() const noexcept -> bool
    {
        if (!State_->Backing)
            return false;
        const auto BlockSize = State_->Backing->BlockSize();
        const auto LimitBlocks = State_->Backing->LimitBytes() / BlockSize;
        const auto UsedBlocks = State_->Backing->UsedBytes() / BlockSize;
        if (LimitBlocks <= UsedBlocks)
            return false;
        const auto AvailableBlocks = LimitBlocks - UsedBlocks;
        // 两个基础方向以外的预算留出一半，避免已有散读块挤占后续连接的必需缓冲。
        const auto ReservedBlocks =
            LimitBlocks > 2U ? (std::max)(std::size_t{1}, (LimitBlocks - 2U) / 2U) : std::size_t{1};
        if (AvailableBlocks < ReservedBlocks)
            return false;
        return AvailableBlocks > ReservedBlocks || State_->UnusedBlocks != nullptr;
    }
} // namespace Prism::Transport
