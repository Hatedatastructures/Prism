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
    /** @brief 保存缓冲块及其在池内链表中的状态。 */
    struct BufferBlock final
    {
        /**
         * @brief 接管字节池分配的一个缓冲块。
         * @param Value 移交的字节存储。
         */
        explicit BufferBlock(Prism::Memory::OwnedBytes&& Value) noexcept : Storage(std::move(Value))
        {
        }

        /** @brief 此块拥有的字节存储。 */
        Prism::Memory::OwnedBytes Storage;
        /** @brief 全部缓冲块链表中的前一个块。 */
        BufferBlock* Previous{nullptr};
        /** @brief 全部缓冲块链表中的后一个块。 */
        BufferBlock* Next{nullptr};
        /** @brief 部分占用链表中的前一个块。 */
        BufferBlock* PartialPrevious{nullptr};
        /** @brief 部分占用链表中的后一个块。 */
        BufferBlock* PartialNext{nullptr};
        /** @brief 空闲块链表中的后一个块。 */
        BufferBlock* UnusedNext{nullptr};
        /** @brief 四个分片的占用位；整块使用时全部置位。 */
        unsigned Used{0};
        /** @brief 此块是否位于部分占用链表。 */
        bool IsPartial{false};
    };

    /** @brief 管理缓冲块、分片归还和空闲裁剪。 */
    struct BufferPoolState final : std::enable_shared_from_this<BufferPoolState>
    {
        /**
         * @brief 保存底层字节池，并按需创建空闲裁剪计时器。
         * @param Value 按值持有的底层字节池。
         * @param Executor 非空时用于执行空闲裁剪的执行器。
         */
        BufferPoolState(std::shared_ptr<Prism::Memory::BytePool> Value, Net::any_io_executor Executor)
            : Backing(std::move(Value))
        {
            if (Executor)
                IdleTrim.emplace(std::move(Executor));
        }

        /** @brief 要求租约全部归还并释放池内缓冲块。 */
        ~BufferPoolState() noexcept;

        /**
         * @brief 从空闲链表取出一个块。
         * @return 空闲块指针；没有空闲块时返回空指针。
         */
        [[nodiscard]] auto TakeUnused() noexcept
            -> BufferBlock*;

        /**
         * @brief 查询可继续分配分片的部分占用块。
         * @return 部分占用链表首块；没有可用块时返回空指针。
         */
        [[nodiscard]] auto FindPartial() const noexcept
            -> BufferBlock*;

        /**
         * @brief 从底层字节池取得新块并加入块链表。
         * @return 成功时返回新块指针；字节池或块分配失败时返回错误。
         */
        [[nodiscard]] auto AddBlock() noexcept
            -> std::expected<BufferBlock*, Prism::Fault::Failure>;

        /**
         * @brief 将非空且未占满的块加入部分占用链表。
         * @param Block 待加入的缓冲块，当前不能在该链表中。
         */
        auto LinkPartial(BufferBlock& Block) noexcept
            -> void;

        /**
         * @brief 将缓冲块从部分占用链表移除。
         * @param Block 待移除的缓冲块；未入链时不操作。
         */
        auto UnlinkPartial(BufferBlock& Block) noexcept
            -> void;

        /**
         * @brief 从块链表移除并释放一个空闲块。
         * @param Block 无活动分片且不在部分占用或空闲链表中的块。
         */
        auto RemoveBlock(BufferBlock& Block) noexcept
            -> void;

        /**
         * @brief 归还租约持有的块或分片并更新链表。
         * @param Block 包含待归还分片的缓冲块。
         * @param Mask 租约占用的分片位，须均已置位。
         */
        auto Release(BufferBlock& Block, unsigned Mask) noexcept
            -> void;

        /** @brief 取消已安排的空闲裁剪，并使旧回调失效。 */
        auto CancelTrim() noexcept
            -> void;

        /** @brief 无活动租约时安排延迟裁剪；已有任务或无计时器时不安排。 */
        auto ScheduleTrim() noexcept
            -> void;

        /**
         * @brief 判断是否应裁剪多余空闲块。
         * @return 至少两个空闲块，且满足“无活动租约或底层池已满”时为 true；否则为 false。
         */
        [[nodiscard]] auto ShouldTrimExcess() const noexcept
            -> bool;

        /** @brief 保留一个空闲热块并释放其余空闲块。 */
        auto TrimExcess() noexcept
            -> void;

        /** @brief 释放空闲链表中的全部缓冲块。 */
        auto Trim() noexcept
            -> void;

        /** @brief 提供块存储的底层字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Backing;
        /** @brief 可选的空闲裁剪计时器。 */
        std::optional<Net::steady_timer> IdleTrim;
        /** @brief 当前持有的全部缓冲块链表。 */
        BufferBlock* Blocks{nullptr};
        /** @brief 部分占用且可继续分配分片的块链表。 */
        BufferBlock* PartialBlocks{nullptr};
        /** @brief 可直接重用的空闲块链表。 */
        BufferBlock* UnusedBlocks{nullptr};
        /** @brief 当前持有的块存储总容量，单位为字节。 */
        std::size_t CapacityBytes{0};
        /** @brief 尚未归还的租约数量。 */
        std::size_t ActiveLeases{0};
        /** @brief 用于使旧裁剪回调失效的代次。 */
        std::uint64_t TrimGeneration{0};
        /** @brief 是否已有空闲裁剪任务等待执行。 */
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

    auto BufferPoolState::TakeUnused() noexcept
        -> BufferBlock*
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

    auto BufferPoolState::FindPartial() const noexcept
        -> BufferBlock*
    {
        return PartialBlocks;
    }

    auto BufferPoolState::LinkPartial(BufferBlock& Block) noexcept
        -> void
    {
        assert(!Block.IsPartial && Block.Used != 0U && Block.Used != 0x0fU);
        Block.PartialNext = PartialBlocks;
        if (PartialBlocks)
            PartialBlocks->PartialPrevious = &Block;
        PartialBlocks = &Block;
        Block.IsPartial = true;
    }

    auto BufferPoolState::UnlinkPartial(BufferBlock& Block) noexcept
        -> void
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

    auto BufferPoolState::AddBlock() noexcept
        -> std::expected<BufferBlock*, Prism::Fault::Failure>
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

    auto BufferPoolState::RemoveBlock(BufferBlock& Block) noexcept
        -> void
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

    auto BufferPoolState::Release(BufferBlock& Block, const unsigned Mask) noexcept
        -> void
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

    auto BufferPoolState::CancelTrim() noexcept
        -> void
    {
        if (!TrimScheduled)
            return;
        ++TrimGeneration;
        TrimScheduled = false;
        if (IdleTrim)
            (void)IdleTrim->cancel();
    }

    auto BufferPoolState::ScheduleTrim() noexcept
        -> void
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

    auto BufferPoolState::ShouldTrimExcess() const noexcept
        -> bool
    {
        return UnusedBlocks && UnusedBlocks->UnusedNext &&
            (ActiveLeases == 0U || (Backing && Backing->UsedBytes() >= Backing->LimitBytes()));
    }

    auto BufferPoolState::TrimExcess() noexcept
        -> void
    {
        auto* Warm = TakeUnused();
        Trim();
        UnusedBlocks = Warm;
    }

    auto BufferPoolState::Trim() noexcept
        -> void
    {
        while (auto* Block = TakeUnused())
            RemoveBlock(*Block);
    }
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    BufferLease::BufferLease(std::shared_ptr<Detail::BufferPoolState> State, Detail::BufferBlock& Block,
                             const unsigned Mask) noexcept
        : State_(std::move(State)), Block_(&Block), Offset_(0), Length_(BufferPool::BlockSize), Mask_(Mask)
    {
        if (Mask != 0x0fU)
        {
            Offset_ = std::countr_zero(Mask) * BufferPool::SmallSize;
            Length_ = BufferPool::SmallSize;
        }
    }

    BufferLease::BufferLease(BufferLease&& Other) noexcept
        : State_(std::move(Other.State_)), Block_(std::exchange(Other.Block_, nullptr)),
          Offset_(Other.Offset_), Length_(Other.Length_), Mask_(Other.Mask_)
    {
    }

    auto BufferLease::operator=(BufferLease&& Other) noexcept
        -> BufferLease&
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

    auto BufferLease::Release() noexcept
        -> void
    {
        if (!State_)
            return;
        auto State = std::move(State_);
        auto* Block = std::exchange(Block_, nullptr);
        State->Release(*Block, Mask_);
    }

    auto BufferLease::Bytes() noexcept
        -> std::span<std::byte>
    {
        if (State_)
        {
            return Block_->Storage.WritableBytes().subspan(Offset_, Length_);
        }
        return std::span<std::byte>{};
    }

    auto BufferLease::Bytes() const noexcept
        -> std::span<const std::byte>
    {
        if (State_)
        {
            return Block_->Storage.Bytes().subspan(Offset_, Length_);
        }
        return std::span<const std::byte>{};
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
        Detail::BufferBlock* Block = nullptr;
        if (Size == SizeClass::Small)
        {
            Block = State_->FindPartial();
        }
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

    auto BufferPool::Trim() noexcept
        -> void
    {
        State_->CancelTrim();
        State_->Trim();
    }

    auto BufferPool::CapacityBytes() const noexcept
        -> std::size_t
    {
        return State_->CapacityBytes;
    }

    auto BufferPool::ActiveLeases() const noexcept
        -> std::size_t
    {
        return State_->ActiveLeases;
    }

    auto BufferPool::HasBlockHeadroom() const noexcept
        -> bool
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
        std::size_t ReservedBlocks = 1;
        if (LimitBlocks > 2U)
        {
            ReservedBlocks = (std::max)(std::size_t{1}, (LimitBlocks - 2U) / 2U);
        }
        if (AvailableBlocks < ReservedBlocks)
            return false;
        return AvailableBlocks > ReservedBlocks || State_->UnusedBlocks != nullptr;
    }
} // namespace Prism::Transport
