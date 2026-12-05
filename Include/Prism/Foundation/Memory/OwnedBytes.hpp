/**
 * @file OwnedBytes.hpp
 * @brief 跨异步边界保活真实存储的可移动字节租约。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool/State.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>

namespace Prism::Memory
{
    class BytePool;

    /**
     * @brief 独占可回收块或连续分片，并共享保活真实存储。
     * @details 同一对象及其借用须串行访问。
     * @note 可跨线程移动；异步访问完成前须保留租约，零长度租约仍占整块。
     *       默认构造、移出或释放后的对象不拥有存储。
     */
    class OwnedBytes final
    {
    public:
        /** @brief 创建不占池容量的空 owner。 */
        OwnedBytes() noexcept = default;

        /** @brief 析构归还本租约的块或分片。 */
        ~OwnedBytes() noexcept;

        /** @brief 禁止复制租约。 @param 1 被禁止复制的租约。 */
        OwnedBytes(const OwnedBytes&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const OwnedBytes&)
            -> OwnedBytes& = delete;

        /**
         * @brief 转移租约；源变为空 owner，已有视图的保活责任随之转移。
         * @param Other 要移出的租约。
         */
        OwnedBytes(OwnedBytes&& Other) noexcept;

        /**
         * @brief 先归还本对象旧租约，再转移源租约；自移动不改变拥有关系。
         * @param Other 要移出的租约。
         * @return 当前对象的引用。
         */
        auto operator=(OwnedBytes&& Other) noexcept
            -> OwnedBytes&;

        /**
         * @brief 借用逻辑长度内的只读字节。
         * @return 不拥有存储的视图；持有租约的对象归还或销毁租约后失效。
         * @details 调用者须先初始化，池复用不清零。
         * @note 移动租约不使视图失效；异步读者须保活持有该租约的对象。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::span<const std::byte>
        {
            if (!State_)
            {
                return {};
            }
            return State_->Block(Index_).subspan(Offset_, Size_);
        }

        /**
         * @brief 借用逻辑长度内的可写范围。
         * @return 不拥有存储的视图；租约归还后失效，不得与其他读写并发访问相同字节。
         */
        [[nodiscard]] auto WritableBytes() noexcept
            -> std::span<std::byte>
        {
            if (!State_)
            {
                return {};
            }
            return State_->Block(Index_).subspan(Offset_, Size_);
        }

        /**
         * @brief 获取逻辑长度。
         * @return 逻辑字节数；零长度不代表租约已归还。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Size_;
        }

        /**
         * @brief 获取预约的连续容量。
         * @return 容量字节数；不拥有存储时为零。
         */
        [[nodiscard]] auto Capacity() const noexcept
            -> std::size_t
        {
            if (!State_)
            {
                return 0;
            }
            return Capacity_;
        }

        /**
         * @brief 在已有预约内修改逻辑长度，不分配、复制或清零字节。
         * @param Size 新逻辑长度，允许零；增长后调用者须写入新增范围再读取。
         * @return 超容量返回 OversizedMsg，原长度和租约不变；否则返回成功状态。
         */
        [[nodiscard]] auto Resize(std::size_t Size) noexcept
            -> std::expected<void, Fault::Failure>;

        /**
         * @brief 归还块或分片并解除存储保活；重复调用安全。
         * @details 敏感内容须在归还前主动擦除。
         * @note 调用前须结束借用和异步访问；可在任意线程调用，但不得与本对象其他操作并发。
         */
        auto Release() noexcept
            -> void;

    private:
        friend class BytePool;

        /**
         * @brief 持有池中的整块租约。
         * @param State 共享保活的池状态。
         * @param Index 已预约块的索引。
         */
        OwnedBytes(std::shared_ptr<Detail::ByteState> State, std::size_t Index) noexcept;

        /**
         * @brief 持有池中的整块或分片租约。
         * @param State 共享保活的池状态。
         * @param Reservation 已预约的块或分片信息。
         */
        OwnedBytes(std::shared_ptr<Detail::ByteState> State,
                   Detail::ByteState::CompactReservation Reservation) noexcept;

        /** @brief 保活底层存储的池状态。 */
        std::shared_ptr<Detail::ByteState> State_;
        /** @brief 租约所在的块索引。 */
        std::size_t Index_{0};
        /** @brief 当前逻辑长度，单位为字节。 */
        std::size_t Size_{0};
        /** @brief 租约在块内的字节偏移。 */
        std::size_t Offset_{0};
        /** @brief 租约的连续容量，单位为字节。 */
        std::size_t Capacity_{0};
        /** @brief 分片占用掩码；零表示整块租约。 */
        std::uint64_t CompactMask_{0};
    };
} // namespace Prism::Memory
