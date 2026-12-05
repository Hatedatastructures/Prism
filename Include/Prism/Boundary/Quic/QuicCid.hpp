/**
 * @file QuicCid.hpp
 * @brief 提供不使用堆分配的固定容量 QUIC 连接标识。
 * @details 最多存放 20 个字节。
 */
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>

namespace Prism::Boundary
{
    /** @brief 按值保存 QUIC 连接标识的字节。 */
    class QuicCid final
    {
    public:
        /** @brief 连接标识的最大字节数。 */
        static constexpr std::size_t Capacity{20U};

        /** @brief 创建空连接标识。 */
        QuicCid() noexcept = default;

        /**
         * @brief 从字节列表创建连接标识。
         * @param Value 输入字节；超过容量时创建空标识。
         */
        QuicCid(const std::initializer_list<std::byte> Value) noexcept
        {
            (void)assign(std::span<const std::byte>(Value.begin(), Value.size()));
        }

        /**
         * @brief 从迭代器范围创建连接标识。
         * @tparam Iterator 可读取字节的迭代器类型。
         * @param First 输入范围的起点。
         * @param Last 输入范围的末尾。
         * @details 输入超过容量时创建空标识。
         * @note 迭代器比较、读取或递增若抛出异常，noexcept 会调用 std::terminate。
         */
        template <typename Iterator>
        QuicCid(const Iterator First, const Iterator Last) noexcept
        {
            (void)assign(First, Last);
        }

        /**
         * @brief 用输入字节替换连接标识。
         * @param Value 待复制的字节。
         * @return 复制成功返回 true；超过容量时清空标识并返回 false。
         */
        [[nodiscard]] auto assign(const std::span<const std::byte> Value) noexcept
            -> bool
        {
            Length_ = 0;
            if (Value.size() > Capacity)
            {
                return false;
            }
            std::copy(Value.begin(), Value.end(), Bytes_.begin());
            Length_ = static_cast<std::uint8_t>(Value.size());
            return true;
        }

        /**
         * @brief 用迭代器范围内的字节替换连接标识。
         * @tparam Iterator 可读取字节的迭代器类型。
         * @param First 输入范围的起点。
         * @param Last 输入范围的末尾。
         * @return 复制成功返回 true；超过容量时清空标识并返回 false。
         * @note 迭代器比较、读取或递增若抛出异常，noexcept 会调用 std::terminate。
         */
        template <typename Iterator>
        [[nodiscard]] auto assign(Iterator First, const Iterator Last) noexcept
            -> bool
        {
            Length_ = 0;
            while (First != Last)
            {
                if (Length_ == Capacity)
                {
                    Length_ = 0;
                    return false;
                }
                Bytes_[Length_++] = static_cast<std::byte>(*First);
                ++First;
            }
            return true;
        }

        /**
         * @brief 用字节视图替换连接标识。
         * @param Value 待复制的字节；超过容量时清空标识。
         * @return 当前对象的引用。
         */
        auto operator=(const std::span<const std::byte> Value) noexcept
            -> QuicCid&
        {
            (void)assign(Value);
            return *this;
        }

        /**
         * @brief 用可转换为只读字节视图的范围替换连接标识。
         * @tparam Range 输入范围类型。
         * @param Value 待复制的范围；超过容量时清空标识。
         * @return 当前对象的引用。
         */
        template <typename Range>
        auto operator=(const Range& Value) noexcept
            -> QuicCid&
            requires requires { std::span<const std::byte>(Value); }
        {
            (void)assign(std::span<const std::byte>(Value));
            return *this;
        }

        /**
         * @brief 用字节列表替换连接标识。
         * @param Value 待复制的字节；超过容量时清空标识。
         * @return 当前对象的引用。
         */
        auto operator=(const std::initializer_list<std::byte> Value) noexcept
            -> QuicCid&
        {
            (void)assign(std::span<const std::byte>(Value.begin(), Value.size()));
            return *this;
        }

        /** @brief 清空连接标识。 */
        auto clear() noexcept
            -> void
        {
            Length_ = 0;
        }

        /**
         * @brief 查询连接标识是否为空。
         * @return 没有字节时返回 true，否则返回 false。
         */
        [[nodiscard]] auto empty() const noexcept
            -> bool
        {
            return Length_ == 0;
        }

        /**
         * @brief 查询连接标识的长度。
         * @return 保存的字节数。
         */
        [[nodiscard]] auto size() const noexcept
            -> std::size_t
        {
            return Length_;
        }

        /**
         * @brief 借用内部字节存储的起点。
         * @return 指向内部存储的指针，有效期不超过当前对象。
         */
        [[nodiscard]] auto data() const noexcept
            -> const std::byte*
        {
            return Bytes_.data();
        }

        /**
         * @brief 借用连接标识的字节范围起点。
         * @return 指向首字节位置的指针，有效期不超过当前对象。
         */
        [[nodiscard]] auto begin() const noexcept
            -> const std::byte*
        {
            return Bytes_.data();
        }

        /**
         * @brief 借用连接标识的字节范围末尾。
         * @return 指向最后一个字节之后的指针，有效期不超过当前对象。
         */
        [[nodiscard]] auto end() const noexcept
            -> const std::byte*
        {
            return Bytes_.data() + Length_;
        }

        /**
         * @brief 借用连接标识的只读字节视图。
         * @return 内部字节的视图，有效期不超过当前对象；标识修改或清空后应重新获取。
         */
        [[nodiscard]] operator std::span<const std::byte>() const noexcept
        {
            return {Bytes_.data(), Length_};
        }

        /**
         * @brief 比较两个连接标识的字节。
         * @param Left 左侧标识。
         * @param Right 右侧标识。
         * @return 长度与字节均相同时返回 true，否则返回 false。
         */
        [[nodiscard]] friend auto operator==(const QuicCid& Left,
                                             const QuicCid& Right) noexcept
            -> bool
        {
            return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
        }

        /**
         * @brief 比较连接标识与字节视图。
         * @param Left 待比较的连接标识。
         * @param Right 待比较的字节视图。
         * @return 长度与字节均相同时返回 true，否则返回 false。
         */
        [[nodiscard]] friend auto operator==(const QuicCid& Left,
                                             const std::span<const std::byte> Right) noexcept
            -> bool
        {
            return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
        }

    private:
        /** @brief 连接标识的固定容量字节存储。 */
        std::array<std::byte, Capacity> Bytes_{};
        /** @brief 当前有效的字节数。 */
        std::uint8_t Length_{0};
    };
} // namespace Prism::Boundary
