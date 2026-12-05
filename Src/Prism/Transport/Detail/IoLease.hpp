/** @file IoLease.hpp @brief 可撤销的借用活动预约，关闭后不再阻塞 drain。 */
#pragma once

#include <cstddef>
#include <optional>
#include <utility>

namespace Prism::Transport::Detail
{
    /**
     * @brief 管理借用流的可撤销活动预约。
     * @tparam Sequence 所持有的活动预约类型。
     * @details 所有方法须在同一串行域调用。
     */
    template <class Sequence>
    class IoLease
    {
    public:
        /**
         * @brief 接管活动预约。
         * @param Reservation 按值移交的预约。
         */
        explicit IoLease(Sequence Reservation) : Reservation_(std::move(Reservation))
        {
        }

        /**
         * @brief 禁止复制活动预约。
         * @param 1 不可复制的预约。
         */
        IoLease(const IoLease&) = delete;

        /**
         * @brief 禁止复制赋值活动预约。
         * @param 1 不可复制的预约。
         * @return 此操作不可调用。
         */
        auto operator=(const IoLease&)
            -> IoLease& = delete;

        /** @brief 记录一项借用 I/O；调用方须先确认尚未撤销。 */
        auto Begin() noexcept
            -> void
        {
            ++Active_;
        }

        /** @brief 离开借用 I/O；已撤销且最后一个方向退出时释放活动预约。 */
        auto End() noexcept
            -> void
        {
            if (Active_ != 0)
                --Active_;
            if (Active_ == 0 && Revoked_)
                Reservation_.reset();
        }

        /** @brief 关闭到达；空闲立即释放，在途由最后一个 End 释放。 */
        auto Revoke() noexcept
            -> void
        {
            Revoked_ = true;
            if (Active_ == 0)
                Reservation_.reset();
        }

        /**
         * @brief 查询是否已撤销借用。
         * @return 已撤销时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRevoked() const noexcept
            -> bool
        {
            return Revoked_;
        }

        /** @brief 把生命周期 pin 转交给逐操作活动后释放持久槽；调用方须已建立后续活动 owner。 */
        auto ReleaseReservation() noexcept
            -> void
        {
            Reservation_.reset();
        }

        /**
         * @brief 检查是否可恢复持久预约。
         * @return 未撤销、无持久预约且没有在途操作时为 true，否则为 false。
         */
        [[nodiscard]] auto CanRestoreReservation() const noexcept
            -> bool
        {
            return !Revoked_ && !Reservation_ && Active_ == 0;
        }

        /**
         * @brief 恢复持久预约。
         * @param Reservation 按值移交的新预约。
         * @details 须先确认可以恢复，且其间不离开串行域。
         */
        auto RestoreReservation(Sequence Reservation) noexcept
            -> void
        {
            Reservation_.emplace(std::move(Reservation));
        }

    private:
        /** @brief 当前持有的持久活动预约。 */
        std::optional<Sequence> Reservation_;
        /** @brief 尚未结束的借用操作数。 */
        std::size_t Active_{0};
        /** @brief 是否已经撤销借用。 */
        bool Revoked_{false};
    };
} // namespace Prism::Transport::Detail
