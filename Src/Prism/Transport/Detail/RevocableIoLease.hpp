/** @file RevocableIoLease.hpp @brief 可撤销的借用活动预约，关闭后不再阻塞 drain。 */
#pragma once

#include <cstddef>
#include <optional>
#include <utility>

namespace Prism::Transport::Detail
{
    /**
     * @brief 在原 executor 串行使用的可撤销活动预约。
     * @details 构造接管一次 IoSequence；Begin/End 标记借用流中的在途读写。Revoke 在关闭命令到达时
     *          标记撤销：空闲时立即释放预约，在途时等待该方向真实完成后再释放，既不让关闭永久等待，
     *          也不提前宣称 I/O 已退出。所有方法要求同一串行域，不提供线程同步或跨域回调。
     */
    template <class Sequence>
    class RevocableIoLease
    {
    public:
        explicit RevocableIoLease(Sequence Reservation) : Reservation_(std::move(Reservation)) {}
        RevocableIoLease(const RevocableIoLease&) = delete;
        auto operator=(const RevocableIoLease&) -> RevocableIoLease& = delete;

        /** @brief 进入一项借用 I/O；关闭随后到达时保留活动槽直到 End。 */
        auto Begin() noexcept -> void
        {
            ++Active_;
        }

        /** @brief 离开借用 I/O；已撤销且最后一个方向退出时释放活动预约。 */
        auto End() noexcept -> void
        {
            if (Active_ != 0)
                --Active_;
            if (Active_ == 0 && Revoked_)
                Reservation_.reset();
        }

        /** @brief 关闭到达；空闲立即释放，在途由最后一个 End 释放。 */
        auto Revoke() noexcept -> void
        {
            Revoked_ = true;
            if (Active_ == 0)
                Reservation_.reset();
        }

        [[nodiscard]] auto IsRevoked() const noexcept -> bool
        {
            return Revoked_;
        }

        /** @brief 把生命周期 pin 转交给逐操作活动后释放持久槽；调用方须已建立后续活动 owner。 */
        auto ReleaseReservation() noexcept -> void
        {
            Reservation_.reset();
        }

        /** @brief 写租约升级前确认仍可恢复独占预约；仅原串行域可调用。 */
        [[nodiscard]] auto CanRestoreReservation() const noexcept -> bool
        {
            return !Revoked_ && !Reservation_ && Active_ == 0;
        }

        /** @brief 调用方须先确认 CanRestoreReservation 且其间没有离开串行域。 */
        auto RestoreReservation(Sequence Reservation) noexcept -> void
        {
            Reservation_.emplace(std::move(Reservation));
        }

    private:
        std::optional<Sequence> Reservation_;
        std::size_t Active_{0};
        bool Revoked_{false};
    };
} // namespace Prism::Transport::Detail
