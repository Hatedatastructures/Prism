/**
 * @file ShakeXof.hpp
 * @brief VMess 分块协议的选项检查和 SHAKE 掩码原语。
 */

#pragma once

#include <Prism/Protocols/Proxy/Vmess/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Vmess
{
    namespace detail
    {
        /**
         * @brief 检查分块选项中的指定标志。
         * @param Options 协商得到的选项位。
         * @param Value 待检查的选项。
         * @return 对应位已设置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasOption(std::uint8_t Options, Option Value) noexcept
            -> bool;
    } // namespace detail

    /** @brief 与 Go sha3.Shake128 兼容的增量 XOF。 */
    class ShakeXof
    {
    public:
        /**
         * @brief 使用种子初始化 SHAKE128 流。
         * @param Seed 调用期间借用的种子字节。
         */
        explicit ShakeXof(std::span<const std::uint8_t> Seed);

        /**
         * @brief 从当前流位置取出字节并推进位置。
         * @param[out] Output 接收输出的缓冲区。
         */
        auto Take(std::span<std::uint8_t> Output)
            -> void;

    private:
        /** @brief 每轮输出块长度，单位为字节。 */
        static constexpr std::size_t Rate = 168;
        /** @brief Keccak 轮常量。 */
        static constexpr std::array<std::uint64_t, 24> RoundConstants{0x0000000000000001ULL,
            0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
            0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
            0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL,
            0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL, 0x8000000000008002ULL,
            0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
            0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

        /**
         * @brief 循环左移 64 位字。
         * @param Value 待旋转的字。
         * @param Count 左移位数，须在 0 至 63 之间。
         * @return 旋转后的字。
         */
        [[nodiscard]] static constexpr auto Rotate(std::uint64_t Value, int Count) noexcept
            -> std::uint64_t
        {
            if (Count == 0)
            {
                return Value;
            }
            return (Value << Count) | (Value >> (64 - Count));
        }

        /**
         * @brief 原地执行 Keccak 状态置换。
         * @param[in,out] State 待置换的状态字。
         */
        static auto Permute(std::array<std::uint64_t, 25>& State) noexcept
            -> void;

        /** @brief SHAKE 内部状态。 */
        std::array<std::uint64_t, 25> State_{};
        /** @brief 当前输出块。 */
        std::array<std::uint8_t, Rate> Buffer_{};
        /** @brief 当前输出块的消费偏移。 */
        std::size_t Cursor_{Rate};
    };
} // namespace Prism::Vmess
