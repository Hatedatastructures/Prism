/**
 * @file Reservation.hpp
 * @brief 原生 QUIC 连接的预约和回调作用域类型。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Quic/Engine/Connection.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <ngtcp2/ngtcp2.h>

namespace Prism::Quic::Detail
{
    /** @brief 持有连接并在退栈时归还已进入的排空预约。 */
    class QuicCore::OperationReservation final
    {
    public:
        /**
         * @brief 保留连接并尝试进入排空活动。
         * @param OwnerValue 按值持有的连接；为空时不进入。
         */
        explicit OperationReservation(std::shared_ptr<QuicSession> OwnerValue) noexcept;

        /**
         * @brief 禁止复制以免重复归还预约。
         * @param 1 被禁止复制的预约。
         */
        OperationReservation(const OperationReservation&) = delete;

        /**
         * @brief 禁止复制赋值以免重复归还预约。
         * @param 1 被禁止复制的预约。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const OperationReservation&) -> OperationReservation& = delete;

        /**
         * @brief 禁止移动赋值以保留已有预约的归还责任。
         * @param 1 被禁止赋值的预约。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(OperationReservation&&) -> OperationReservation& = delete;

        /**
         * @brief 转移连接及已进入预约的归还责任。
         * @param Other 移交预约的源对象。
         */
        OperationReservation(OperationReservation&& Other) noexcept;

        /** @brief 退出时归还已进入的排空活动。 */
        ~OperationReservation() noexcept;

        /**
         * @brief 查询是否进入排空活动。
         * @return 已进入返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept;

    private:
        /** @brief 持有的连接；进入失败时仍持有，可随移动构造转移。 */
        std::shared_ptr<QuicSession> Owner_;
        /** @brief 是否成功进入排空活动并需要归还。 */
        bool Entered_{false};
    };

    /** @brief 跟踪原生回调深度，以便延后冲刷及关闭。 */
    class QuicCore::NativeCallbackScope final
    {
    public:
        /**
         * @brief 进入一次原生回调作用域。
         * @param Owner 借用的连接，须保持有效至作用域结束。
         */
        explicit NativeCallbackScope(QuicSession& Owner) noexcept;

        /** @brief 离开回调深度；最外层退出时调度待冲刷工作。 */
        ~NativeCallbackScope() noexcept;

        /**
         * @brief 禁止复制以免重复减少回调深度。
         * @param 1 被禁止复制的作用域。
         */
        NativeCallbackScope(const NativeCallbackScope&) = delete;

        /**
         * @brief 禁止复制赋值以免重复减少回调深度。
         * @param 1 被禁止复制的作用域。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const NativeCallbackScope&) -> NativeCallbackScope& = delete;

    private:
        /** @brief 记录回调深度的借用连接。 */
        QuicSession& Owner_;
    };

    /** @brief 在构建前预约有界发送槽，未提交时回滚。 */
    class QuicCore::OutboundReservation final
    {
    public:
        /**
         * @brief 为待构建包尝试占用一个发送槽。
         * @param Owner 借用的连接，须保持有效至预约退出。
         * @param Control 为 true 时占用控制包额度，否则占用数据包额度。
         * @return 成功返回已占用的发送槽预约；额度已满时返回 ResourceUnavailable 错误。
         */
        [[nodiscard]] static auto TryReserve(QuicSession& Owner, bool Control)
            -> std::expected<OutboundReservation, Prism::Fault::Failure>;

        /**
         * @brief 转移发送槽预约的提交与回滚责任。
         * @param Other 移交预约的源对象。
         */
        OutboundReservation(OutboundReservation&& Other) noexcept;

        /** @brief 未提交时登记槽位回滚，并推进预约退休。 */
        ~OutboundReservation() noexcept;

        /**
         * @brief 禁止复制以免重复回滚发送槽。
         * @param 1 被禁止复制的预约。
         */
        OutboundReservation(const OutboundReservation&) = delete;

        /**
         * @brief 禁止复制赋值以免重复回滚发送槽。
         * @param 1 被禁止复制的预约。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const OutboundReservation&) -> OutboundReservation& = delete;

        /**
         * @brief 禁止移动赋值以保留已有预约的回滚责任。
         * @param 1 被禁止赋值的预约。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(OutboundReservation&&) -> OutboundReservation& = delete;

        /**
         * @brief 借用当前预约的发送包。
         * @return 队列包引用；提交或回滚后不应继续依赖。
         */
        [[nodiscard]] auto Packet() noexcept
            -> QuicPacket&;

        /**
         * @brief 提交已构建的发送包。
         * @param Length 已构建长度，须大于零且不超过包容量。
         * @param Path 调用期间借用的原生路径，用于读取远端地址。
         * @return 成功表示发送槽已提交；长度越界、预约无效、连接关闭或远端地址无效时返回错误。
         */
        [[nodiscard]] auto Queue(std::size_t Length, const ngtcp2_path& Path)
            -> std::expected<void, Prism::Fault::Failure>;

    private:
        /**
         * @brief 用已分配的发送槽构造预约。
         * @param Owner 借用的连接指针。
         * @param Packet 借用的已分配出站包指针。
         */
        OutboundReservation(QuicSession* Owner, QuicPacket* Packet) noexcept;

        /** @brief 未提交时借用的连接；提交或移交后置空。 */
        QuicSession* Owner_;
        /** @brief 指向预留的队列包；队列回收后失效。 */
        QuicPacket* Packet_;
    };

    /** @brief 在作用域退出时尝试归还借用通道的许可。 */
    class QuicCore::WritePermitRelease final
    {
    public:
        /**
         * @brief 借用待归还许可的通道。
         * @param Permit 须保持有效至本对象析构的许可通道。
         */
        explicit WritePermitRelease(NotifyChannel& Permit) noexcept;

        /** @brief 析构时尽力向通道归还许可；通道拒绝时忽略结果。 */
        ~WritePermitRelease() noexcept;

        /**
         * @brief 禁止复制以免重复归还许可。
         * @param 1 被禁止复制的归还对象。
         */
        WritePermitRelease(const WritePermitRelease&) = delete;

        /**
         * @brief 禁止复制赋值以免重复归还许可。
         * @param 1 被禁止复制的归还对象。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const WritePermitRelease&) -> WritePermitRelease& = delete;

    private:
        /** @brief 用于归还许可的借用通道。 */
        NotifyChannel& Permit_;
    };

    /** @brief 登记等待者并在作用域退出时递减计数。 */
    class QuicCore::WaiterReservation final
    {
    public:
        /**
         * @brief 登记一个等待者。
         * @param Count 借用的等待者计数，须保持有效至本对象析构。
         */
        explicit WaiterReservation(std::size_t& Count) noexcept : Count_(Count)
        {
            ++Count_;
        }

        /** @brief 退栈时递减所登记的等待者计数。 */
        ~WaiterReservation() noexcept
        {
            --Count_;
        }

        /**
         * @brief 禁止复制以免重复递减等待者计数。
         * @param 1 被禁止复制的预约。
         */
        WaiterReservation(const WaiterReservation&) = delete;

        /**
         * @brief 禁止复制赋值以免重复递减等待者计数。
         * @param 1 被禁止复制的预约。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const WaiterReservation&) -> WaiterReservation& = delete;

    private:
        /** @brief 借用的等待者计数。 */
        std::size_t& Count_;
    };
} // namespace Prism::Quic::Detail
