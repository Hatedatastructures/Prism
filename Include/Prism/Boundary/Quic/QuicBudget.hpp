/**
 * @file QuicBudget.hpp
 * @brief Boundary 共享 QUIC 连接预算及已接收数据报计数。
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace Prism::Boundary
{

    /** @brief 未知 CID admission 的 typed 结果。 */
    enum class QuicAdmissionDisposition : std::uint8_t
    {
        /** @brief 当前入口未处理该数据报。 */
        NotHandled,
        /** @brief 准入或数据报已被接纳。 */
        Accepted,
        /** @brief 新连接的准入预算已满。 */
        CapacityExceeded,
        /** @brief 准入或后续处理被拒绝。 */
        Rejected,
    };

    /** @brief QUIC admission 的冷路径上限。 */
    struct QuicAdmissionBudgetLimits final
    {
        /** @brief 共享预算允许的最大活动连接数；零表示不准入。 */
        std::size_t MaxConnections{4096};
    };

    /** @brief 为共用本预算的入口原子计数活动 QUIC 连接预约。 */
    class QuicBudget final
    {
        /** @brief 保存预算上限、活动连接和已接纳数据报计数。 */
        struct State;

    public:
        /** @brief 一个 unique owner 的共享连接槽。 */
        class Reservation final
        {
        public:
            /**
             * @brief 禁止复制连接预算预约。
             * @param 1 被禁止复制的预约。
             */
            Reservation(const Reservation&) = delete;

            /**
             * @brief 禁止复制赋值连接预算预约。
             * @param 1 被禁止复制的预约。
             * @return 此操作已禁用。
             */
            auto operator=(const Reservation&)
                -> Reservation& = delete;

            /** @brief 未转交的预约在析构时归还；已转交的预约须由关闭 owner 完成。 */
            ~Reservation();

            /**
             * @brief 将待处理预约转交给连接 owner。
             * @return 本次成功转交返回 true；预约不在待处理状态时返回 false。
             * @details 转交后析构不会归还容量。
             */
            [[nodiscard]] auto RetainOwner() noexcept
                -> bool;

            /** @brief 返还预约容量；须在真实关闭或确认没有连接 owner 后调用，可重复调用。 */
            auto Complete() noexcept
                -> void;

            /** @brief 将共享数据报计数增加一次；本方法不检查预约是否已归还。 */
            auto RecordAcceptedPacket() noexcept
                -> void;

        private:
            friend class QuicBudget;

            /** @brief 连接预约的计数、转交和归还阶段。 */
            enum class ReservationState : std::uint8_t
            {
                /** @brief 尚未计入活动连接。 */
                Uncounted,
                /** @brief 已计数但尚未转交 owner。 */
                Pending,
                /** @brief 已转交 owner，等待显式完成。 */
                Owned,
                /** @brief 已归还或尚未取得容量。 */
                Released,
            };

            /**
             * @brief 创建尚未计数的预约。
             * @param StateValue 共享预算状态。
             */
            explicit Reservation(std::shared_ptr<State> StateValue);

            /** @brief 在成功增加活动连接计数后标记为待转交。 */
            auto Count() noexcept
                -> void;

            /** @brief 保活共享预算状态。 */
            std::shared_ptr<State> State_;
            /** @brief 当前预约的计数和转交状态。 */
            std::atomic<ReservationState> ReservationState_{ReservationState::Uncounted};
        };

        /**
         * @brief 创建具有固定上限的共享预算。
         * @param Limits 连接数上限。
         */
        explicit QuicBudget(QuicAdmissionBudgetLimits Limits = {});

        /**
         * @brief 尝试为连接取得一个预约槽。
         * @return 成功返回预约的共享指针；达到上限时返回空指针。
         * @note 预约分配失败时异常向调用方传播。
         */
        [[nodiscard]] auto TryReserve()
            -> std::shared_ptr<Reservation>;

        /**
         * @brief 查询当前活动预约数。
         * @return 读取时尚未归还的连接槽数，包括尚未转交的预约。
         */
        [[nodiscard]] auto ActiveConnections() const noexcept
            -> std::size_t;

        /**
         * @brief 查询共享预算的累计接纳数据报数。
         * @return 已记录的数据报数量。
         */
        [[nodiscard]] auto AcceptedPackets() const noexcept
            -> std::size_t;

        /**
         * @brief 查询预算上限。
         * @return 创建时设置的上限副本。
         */
        [[nodiscard]] auto Limits() const noexcept
            -> QuicAdmissionBudgetLimits;

    private:
        /** @brief 所有预约共享的计数和上限。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Boundary
