/**
 * @file PendingWire.hpp
 * @brief 握手阶段同读尾部字节的顺序消费缓冲。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::Transport
{
    /** @brief 保存握手读取超出的后续字节并按顺序无搬移消费。 */
    class PendingWire final
    {
    public:
        /**
         * @brief 查询是否仍有尚未消费的缓冲字节。
         * @return 仍有待消费字节时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasData() const noexcept
            -> bool
        {
            return Offset_ < Bytes_.size();
        }

        /**
         * @brief 保存握手文本中位于指定偏移之后的尾部字节。
         * @param Data 调用期间借用的完整握手读取文本。
         * @param Offset 首部结束位置之后的首字节偏移；越界时清空缓冲。
         */
        auto PreserveTail(const std::string_view Data, const std::size_t Offset)
            -> void
        {
            Clear();
            if (Offset < Data.size())
            {
                const auto* Begin = reinterpret_cast<const std::byte*>(Data.data() + Offset);
                Bytes_.assign(Begin, Begin + (Data.size() - Offset));
            }
        }

        /**
         * @brief 将未消费字节复制到调用方缓冲，并在耗尽后释放存储。
         * @param[out] Buffer 调用期间借用的输出缓冲。
         * @return 已复制的字节数与空失败；空缓冲或已耗尽时返回 0 字节成功。
         */
        [[nodiscard]] auto Take(std::span<std::byte> Buffer) noexcept
            -> Prism::IoResult
        {
            if (Buffer.empty() || Offset_ >= Bytes_.size())
            {
                return {0U, {}};
            }
            const auto Count = (std::min)(Buffer.size(), Bytes_.size() - Offset_);
            std::memcpy(Buffer.data(), Bytes_.data() + Offset_, Count);
            Offset_ += Count;
            if (Offset_ == Bytes_.size())
            {
                Clear();
            }
            return {Count, {}};
        }

        /** @brief 清空所有缓冲字节并归零消费偏移。 */
        auto Clear() noexcept
            -> void
        {
            Bytes_.clear();
            Offset_ = 0U;
        }

    private:
        /** @brief 握手阶段保留的待交付字节。 */
        std::vector<std::byte> Bytes_;
        /** @brief 下一待交付字节的偏移。 */
        std::size_t Offset_{0U};
    };
} // namespace Prism::Transport
