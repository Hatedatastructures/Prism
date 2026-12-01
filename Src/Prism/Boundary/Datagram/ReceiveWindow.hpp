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
        static constexpr std::size_t Depth{8U};
        static constexpr std::size_t BufferSize{65536U};

        struct Slot final
        {
            std::array<std::byte, BufferSize> Buffer;
            boost::asio::ip::udp::endpoint Peer;
            boost::asio::cancellation_signal Cancellation;
            boost::system::error_code Error;
            std::size_t Size{0U};
            bool Completed{false};
            bool InFlight{false};
        };

        [[nodiscard]] auto At(const std::size_t Index) noexcept -> Slot&
        {
            return Slots_[Index];
        }
        [[nodiscard]] auto HasReady() const noexcept -> bool
        {
            return Slots_[Next_].Completed;
        }
        [[nodiscard]] auto NextIndex() const noexcept -> std::size_t
        {
            return Next_;
        }

        auto Complete(const std::size_t Index, boost::system::error_code Error,
            const std::size_t Size) noexcept -> void
        {
            auto& Item = Slots_[Index];
            Item.Error = Error;
            Item.Size = Size;
            Item.Completed = true;
        }

        auto Retire() noexcept -> void
        {
            // 只能退休连续前缀，复用该槽时新操作排在其他已投递操作之后。
            Slots_[Next_].Completed = false;
            Next_ = (Next_ + 1U) % Depth;
        }

    private:
        std::array<Slot, Depth> Slots_;
        std::size_t Next_{0U};
    };
} // namespace Prism::Boundary::Detail
