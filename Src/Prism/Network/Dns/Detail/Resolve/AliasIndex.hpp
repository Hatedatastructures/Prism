/**
 * @file AliasIndex.hpp
 * @brief 当前完整 DNS 报文的有界 CNAME 偏移索引。
 */
#pragma once

#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Dns/Detail/Message/Record.hpp>

#include <array>
#include <expected>
#include <optional>
#include <utility>

namespace Prism::Network::Dns::Detail
{
    /** @brief 索引只保存已验证记录的偏移，名字和目标均复用唯一解析事实。 */
    struct AliasEntry final
    {
        /** @brief 记录名称在完整报文中的偏移。 */
        std::uint16_t NameOffset{0};
        /** @brief CNAME 目标数据在完整报文中的偏移。 */
        std::uint16_t TargetOffset{0};
        /** @brief CNAME 目标数据在报文中的字节数。 */
        std::uint16_t TargetLength{0};
    };

    /**
     * @brief 同步关联扫描 owner；八项内联，后续六字节元数据按需进入一个池块。
     * @details 只借用当前完整报文。
     * @note 排序采用原地堆排序；池块租约随索引销毁归还。
     */
    class AliasIndex final
    {
    public:
        /**
         * @brief 创建报文偏移索引。
         * @param Data 借用的完整 DNS 报文，须保活至索引销毁。
         */
        explicit AliasIndex(const std::span<const std::uint8_t> Data) noexcept : Data_(Data)
        {
        }

        /**
         * @brief 读取已登记条目数量。
         * @return 当前索引条目数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Size_;
        }

        /**
         * @brief 追加一个已验证记录的偏移。
         * @param Entry 待保存的记录偏移。
         * @param Pool 按需提供溢出存储的字节池。
         * @return 成功表示条目已追加，池块不足时返回错误。
         */
        [[nodiscard]] auto TryAppend(const AliasEntry Entry, Memory::BytePool& Pool) noexcept
            -> std::expected<void, Fault::Failure>
        {
            if (Size_ < Inline_.size())
            {
                Inline_[Size_++] = Entry;
                return {};
            }
            if (Storage_.Capacity() == 0)
            {
                if (Pool.BlockSize() < EntrySize)
                    return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
                auto Acquired = Pool.TryAcquire(0);
                if (!Acquired)
                    return std::unexpected(Acquired.error());
                Storage_ = std::move(*Acquired);
            }
            const auto Offset = Storage_.Size();
            if (Storage_.Capacity() - Offset < EntrySize)
                return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
            const auto Resized = Storage_.Resize(Offset + EntrySize);
            if (!Resized)
                return Resized;
            Store(Size_, Entry);
            ++Size_;
            return {};
        }

        /**
         * @brief 原地按名称排序。
         * @return 成功表示排序完成；名称读取失败返回原始 Failure，不应查询未完成的索引。
         */
        [[nodiscard]] auto Sort() noexcept
            -> std::expected<void, Fault::Failure>
        {
            for (auto Root = Size_ / 2; Root != 0; --Root)
            {
                const auto Sorted = Sift(Root - 1, Size_);
                if (!Sorted)
                    return Sorted;
            }
            for (auto End = Size_; End > 1; --End)
            {
                Swap(0, End - 1);
                const auto Sorted = Sift(0, End - 1);
                if (!Sorted)
                    return Sorted;
            }
            return {};
        }

        /**
         * @brief 在已排序索引中二分定位 owner 的 CNAME 目标。
         * @param Owner 待查找的问题名。
         * @return 命中返回目标，未命中返回空值；名称无效或多个目标冲突时返回错误。
         */
        [[nodiscard]] auto Find(const DecodedName& Owner) const noexcept
            -> std::expected<std::optional<DecodedName>, Fault::Failure>
        {
            std::size_t First = 0;
            auto Last = Size_;
            while (First < Last)
            {
                const auto Middle = First + (Last - First) / 2;
                const auto Name = NameAt(Middle);
                if (!Name)
                    return std::unexpected(Name.error());
                if (Name->View() < Owner.View())
                    First = Middle + 1;
                else
                    Last = Middle;
            }
            std::optional<DecodedName> Target;
            for (auto Index = First; Index < Size_; ++Index)
            {
                const auto Name = NameAt(Index);
                if (!Name)
                    return std::unexpected(Name.error());
                if (Name->View() != Owner.View())
                    break;
                const auto Entry = Load(Index);
                NameCursor Cursor{Data_, Entry.TargetOffset};
                const auto Next = ReadName(Cursor);
                if (!Next)
                    return std::unexpected(Next.error());
                if (Cursor.Offset != static_cast<std::size_t>(Entry.TargetOffset) + Entry.TargetLength ||
                    (Target && Target->View() != Next->View()))
                    return std::unexpected(Fault::Failure{Fault::Code::ProtocolError, {}});
                Target = *Next;
            }
            return Target;
        }

    private:
        /** @brief 溢出存储中单个索引条目的字节数。 */
        static constexpr std::size_t EntrySize = 6;

        /**
         * @brief 读取内联或溢出存储中的条目。
         * @param Index 小于当前条目数的索引。
         * @return 按值返回的记录偏移。
         */
        [[nodiscard]] auto Load(const std::size_t Index) const noexcept
            -> AliasEntry
        {
            if (Index < Inline_.size())
                return Inline_[Index];
            const auto Bytes = Storage_.Bytes().subspan((Index - Inline_.size()) * EntrySize, EntrySize);
            return {GetOffset(Bytes.first(2)), GetOffset(Bytes.subspan(2, 2)), GetOffset(Bytes.last(2))};
        }

        /**
         * @brief 写入内联或已分配的溢出存储。
         * @param Index 已准备好存储空间的索引。
         * @param Entry 待写入的记录偏移。
         */
        auto Store(const std::size_t Index, const AliasEntry Entry) noexcept
            -> void
        {
            if (Index < Inline_.size())
            {
                Inline_[Index] = Entry;
                return;
            }
            const auto Bytes =
                Storage_.WritableBytes().subspan((Index - Inline_.size()) * EntrySize, EntrySize);
            PutOffset(Bytes.first(2), Entry.NameOffset);
            PutOffset(Bytes.subspan(2, 2), Entry.TargetOffset);
            PutOffset(Bytes.last(2), Entry.TargetLength);
        }

        /**
         * @brief 按网络字节序读取偏移。
         * @param Bytes 至少包含两个字节的视图。
         * @return 解析得到的 16 位偏移。
         */
        [[nodiscard]] static auto GetOffset(const std::span<const std::byte> Bytes) noexcept
            -> std::uint16_t
        {
            return static_cast<std::uint16_t>(
                (std::to_integer<std::uint8_t>(Bytes[0]) << 8) | std::to_integer<std::uint8_t>(Bytes[1]));
        }

        /**
         * @brief 按网络字节序写入偏移。
         * @param[out] Bytes 至少包含两个字节的可写视图。
         * @param Value 待构建的 16 位偏移。
         */
        static auto PutOffset(const std::span<std::byte> Bytes, const std::uint16_t Value) noexcept
            -> void
        {
            Bytes[0] = static_cast<std::byte>(Value >> 8);
            Bytes[1] = static_cast<std::byte>(Value & 0xFFu);
        }

        /**
         * @brief 从报文解析指定条目的名称。
         * @param Index 小于当前条目数的索引。
         * @return 解析后的名称，读取失败时返回原始错误。
         */
        [[nodiscard]] auto NameAt(const std::size_t Index) const noexcept
            -> std::expected<DecodedName, Fault::Failure>
        {
            NameCursor Cursor{Data_, Load(Index).NameOffset};
            return ReadName(Cursor);
        }

        /**
         * @brief 按名称比较两个条目。
         * @param Left 左侧条目索引。
         * @param Right 右侧条目索引。
         * @return 左侧名称较小时为 true，否则为 false；读取失败时返回错误。
         */
        [[nodiscard]] auto Less(const std::size_t Left, const std::size_t Right) const noexcept
            -> std::expected<bool, Fault::Failure>
        {
            const auto First = NameAt(Left);
            if (!First)
                return std::unexpected(First.error());
            const auto Second = NameAt(Right);
            if (!Second)
                return std::unexpected(Second.error());
            return First->View() < Second->View();
        }

        /**
         * @brief 交换两个已登记的索引条目。
         * @param Left 左侧条目索引。
         * @param Right 右侧条目索引。
         */
        auto Swap(const std::size_t Left, const std::size_t Right) noexcept
            -> void
        {
            const auto First = Load(Left);
            const auto Second = Load(Right);
            Store(Left, Second);
            Store(Right, First);
        }

        /**
         * @brief 对指定范围执行堆排序的下沉步骤。
         * @param Root 下沉起点。
         * @param Count 参与调整的条目数。
         * @return 调整成功时成功，名称读取失败时返回错误。
         */
        [[nodiscard]] auto Sift(std::size_t Root, const std::size_t Count) noexcept
            -> std::expected<void, Fault::Failure>
        {
            while (Root < Count / 2)
            {
                auto Child = Root * 2 + 1;
                if (Child + 1 < Count)
                {
                    const auto Compared = Less(Child, Child + 1);
                    if (!Compared)
                        return std::unexpected(Compared.error());
                    if (*Compared)
                        ++Child;
                }
                const auto Compared = Less(Root, Child);
                if (!Compared)
                    return std::unexpected(Compared.error());
                if (!*Compared)
                    break;
                Swap(Root, Child);
                Root = Child;
            }
            return {};
        }

        /** @brief 借用的完整 DNS 报文。 */
        std::span<const std::uint8_t> Data_;
        /** @brief 最多八个条目的内联存储。 */
        std::array<AliasEntry, 8> Inline_{};
        /** @brief 超出内联容量后的池块租约。 */
        Memory::OwnedBytes Storage_;
        /** @brief 已经登记的条目数。 */
        std::size_t Size_{0};
    };
} // namespace Prism::Network::Dns::Detail
