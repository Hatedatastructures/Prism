/**
 * @file ConnectionId.hpp
 * @brief QUIC CID 的无堆分配、固定上限值类型。
 * @details RFC 9000 将 CID 限制为 20 字节。入口分类、CID 分发和连接注册表均可
 *          在热路径直接复制该值，避免为每个 UDP 包构造 vector 或 string。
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
    class QuicConnectionId final
    {
    public:
        static constexpr std::size_t Capacity{20U};

        QuicConnectionId() noexcept = default;

        QuicConnectionId(const std::initializer_list<std::byte> Value) noexcept
        {
            (void)assign(std::span<const std::byte>(Value.begin(), Value.size()));
        }

        template<typename Iterator>
        QuicConnectionId(const Iterator First, const Iterator Last) noexcept
        {
            (void)assign(First, Last);
        }

        [[nodiscard]] auto assign(const std::span<const std::byte> Value) noexcept -> bool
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

        template<typename Iterator>
        [[nodiscard]] auto assign(Iterator First, const Iterator Last) noexcept -> bool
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

        auto operator=(const std::span<const std::byte> Value) noexcept -> QuicConnectionId &
        {
            (void)assign(Value);
            return *this;
        }

        template<typename Range>
        auto operator=(const Range &Value) noexcept -> QuicConnectionId &
            requires requires { std::span<const std::byte>(Value); }
        {
            (void)assign(std::span<const std::byte>(Value));
            return *this;
        }

        auto operator=(const std::initializer_list<std::byte> Value) noexcept -> QuicConnectionId &
        {
            (void)assign(std::span<const std::byte>(Value.begin(), Value.size()));
            return *this;
        }

        auto clear() noexcept -> void
        {
            Length_ = 0;
        }

        [[nodiscard]] auto empty() const noexcept -> bool
        {
            return Length_ == 0;
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t
        {
            return Length_;
        }

        [[nodiscard]] auto data() const noexcept -> const std::byte *
        {
            return Bytes_.data();
        }

        [[nodiscard]] auto begin() const noexcept -> const std::byte *
        {
            return Bytes_.data();
        }

        [[nodiscard]] auto end() const noexcept -> const std::byte *
        {
            return Bytes_.data() + Length_;
        }

        [[nodiscard]] operator std::span<const std::byte>() const noexcept
        {
            return {Bytes_.data(), Length_};
        }

        [[nodiscard]] friend auto operator==(
            const QuicConnectionId &Left, const QuicConnectionId &Right) noexcept -> bool
        {
            return Left.size() == Right.size() &&
                std::equal(Left.begin(), Left.end(), Right.begin());
        }

        [[nodiscard]] friend auto operator==(
            const QuicConnectionId &Left, const std::span<const std::byte> Right) noexcept -> bool
        {
            return Left.size() == Right.size() &&
                std::equal(Left.begin(), Left.end(), Right.begin());
        }

    private:
        std::array<std::byte, Capacity> Bytes_{};
        std::uint8_t Length_{0};
    };
} // namespace Prism::Boundary
