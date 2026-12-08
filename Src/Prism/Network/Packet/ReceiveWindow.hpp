/** @file ReceiveWindow.hpp @brief UDP 接收槽拥有缓冲并按提交顺序退休。 */
#pragma once

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>

namespace Prism::Boundary::Detail
{
    /** @brief 固定容量的拥有型接收槽；仅由 socket strand 读写。 */
    class ReceiveWindow final
    {
    public:
        /** @brief 接收窗口中的固定槽位数。 */
        static constexpr std::size_t Depth{8U};
        /** @brief 每个槽位的接收缓冲容量，单位为字节。 */
        static constexpr std::size_t BufferSize{65536U};

        /** @brief 持有一次 UDP 接收的缓冲、来源、取消和完成状态。 */
        struct Slot final
        {
            /** @brief 本槽拥有并供接收操作写入的缓冲。 */
            std::array<std::byte, BufferSize> Buffer;
            /** @brief 本次接收获得的远端地址。 */
            boost::asio::ip::udp::endpoint Peer;
            /** @brief 用于取消该槽位在途接收的信号。 */
            boost::asio::cancellation_signal Cancellation;
            /** @brief 已完成接收的错误码。 */
            boost::system::error_code Error;
            /** @brief 已完成接收的字节数。 */
            std::size_t Size{0U};
            /** @brief 该槽位是否已记录接收完成。 */
            bool Completed{false};
            /** @brief 该槽位是否有尚未返回的接收操作。 */
            bool InFlight{false};
        };

        /**
         * @brief 借用指定接收槽。
         * @param Index 小于 Depth 的槽位索引。
         * @return 对槽位的引用，有效期不超过接收窗口；槽位复用时内容可被覆盖。
         */
        [[nodiscard]] auto At(const std::size_t Index) noexcept
            -> Slot&
        {
            return Slots_[Index];
        }

        /**
         * @brief 查询按提交顺序位于队首的槽位。
         * @return 队首已完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasReady() const noexcept
            -> bool
        {
            return Slots_[Next_].Completed;
        }

        /**
         * @brief 查询当前队首槽位索引。
         * @return 下一次按顺序退休的槽位索引。
         */
        [[nodiscard]] auto NextIndex() const noexcept
            -> std::size_t
        {
            return Next_;
        }

        /**
         * @brief 保存指定槽位的接收结果并标记完成。
         * @param Index 小于 Depth 的槽位索引。
         * @param Error 同次接收的错误码。
         * @param Size 同次接收的字节数。
         */
        auto Complete(const std::size_t Index, boost::system::error_code Error,
            const std::size_t Size) noexcept
            -> void
        {
            auto& Item = Slots_[Index];
            Item.Error = Error;
            Item.Size = Size;
            Item.Completed = true;
        }

        /** @brief 退休当前队首并推进到下一槽位；调用方须先确认队首已完成。 */
        auto Retire() noexcept
            -> void
        {
            // 只能退休连续前缀，复用该槽时新操作排在其他已投递操作之后。
            Slots_[Next_].Completed = false;
            Next_ = (Next_ + 1U) % Depth;
        }

    private:
        /** @brief 按提交顺序循环复用的拥有型槽位。 */
        std::array<Slot, Depth> Slots_;
        /** @brief 下一次按顺序退休的槽位索引。 */
        std::size_t Next_{0U};
    };
} // namespace Prism::Boundary::Detail
