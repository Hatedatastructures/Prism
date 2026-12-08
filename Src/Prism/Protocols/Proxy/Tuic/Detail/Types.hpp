/**
 * @file Types.hpp
 * @brief TUIC 准入输入、预约和任务结果的私有嵌套类型。
 */
#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>

namespace Prism::Tuic
{
    /** @brief 区分连接准入输入、关闭请求与 Native 关闭回执。 */
    enum class ConnAdmit::InputKind : std::uint8_t
    {
        /** @brief 原生单向认证流输入。 */
        Authentication,
        /** @brief TLS exporter 交付。 */
        Exporter,
        /** @brief 原生双向流输入。 */
        Stream,
        /** @brief 包 provider 输入。 */
        Datagram,
        /** @brief 本地关闭请求。 */
        Close,
        /** @brief Native 连接关闭回执。 */
        NativeClosed
    };

    /** @brief 持有准入输入的排空预约和待处理计数。 */
    struct ConnAdmit::InputReservation final
    {
        /** @brief 接管已经进入的输入屏障预约及可选计数。
         * @param Barrier 已成功进入的屏障，须活至预约归还。
         * @param Count 可选待处理计数；非空时归还时递减。
         */
        InputReservation(Prism::Lifecycle::DrainFence& Barrier, std::atomic<std::size_t>* Count);

        /** @brief 转移输入预约和计数归还责任。
         * @param Other 移交责任的源预约。
         */
        InputReservation(InputReservation&& Other) noexcept;

        /** @brief 非自赋值时先释放当前预约，再转移来源的归还责任。
         * @param Other 移交责任的源预约。
         * @return 当前预约对象。
         */
        auto operator=(InputReservation&& Other) noexcept -> InputReservation&;

        /** @brief 禁止复制以避免重复归还输入预约。
         * @param 1 被禁止复制的预约。
         */
        InputReservation(const InputReservation&) = delete;

        /** @brief 归还仍持有的输入预约与可选计数。 */
        ~InputReservation() noexcept;

        /** @brief 依次归还输入屏障和可选计数，可重复调用。 */
        auto Reset() noexcept
            -> void;

        /** @brief 已进入的输入排空屏障预约。 */
        std::optional<Prism::Lifecycle::DrainReservation> Barrier_{};
        /** @brief 可选的待处理输入计数；非空时归还。 */
        std::atomic<std::size_t>* Count_{};
    };

    /** @brief 承载准入事件、关联资源及输入预约。 */
    struct ConnAdmit::InputEvent final
    {
        /** @brief 输入事件种类。 */
        InputKind Kind{InputKind::Authentication};
        /** @brief 已适配或待清理的共享载体。 */
        Prism::SharedIoTransport Carrier{};
        /** @brief 待交付的原生流 provider。 */
        Prism::Quic::SharedStreamProvider StreamProvider{};
        /** @brief 待交付的包 provider。 */
        Prism::Quic::SharedDatagramProvider Provider{};
        /** @brief 待交付的 TLS exporter。 */
        KeyingMaterialExporter Exporter{};
        /** @brief 随事件持有的可选输入预约。 */
        std::optional<InputReservation> Reservation{};
    };

    /** @brief 保存被拒绝传输的排空结果及输入预约。 */
    struct ConnAdmit::RejectedDrainCompletion final
    {
        /** @brief 被拒绝并等待排空的载体。 */
        Prism::SharedIoTransport Carrier;
        /** @brief 排空完成回调持有的输入预约。 */
        InputReservation Reservation;
        /** @brief 排空协程的异常。 */
        std::exception_ptr Error;
        /** @brief 排空协程交付的结果。 */
        std::expected<void, Prism::Fault::Failure> Result;
    };

    /** @brief 首次真实 Post 拒收时懒分配；弱槽只索引 Storage 已拥有的输入实物。 */
    struct ConnAdmit::RetryableInputIndex final
    {
        /** @brief 指向可重投交付的原子弱索引槽。 */
        std::array<std::atomic<std::weak_ptr<InDeliver>>, MaxRetryableInputDeliveries> Slots{};
    };

    /** @brief 汇总流任务的执行、清理结果及保留的配额。 */
    struct ConnAdmit::StreamTaskResult final
    {
        /** @brief 握手后拨号或转发阶段的失败。 */
        std::optional<Prism::Fault::Failure> OperationFailure{};
        /** @brief 载体清理或排空阶段的失败。 */
        std::optional<Prism::Fault::Failure> CleanupFailure{};
        /** @brief 清理失败时继续持有的流配额租约。 */
        std::optional<Prism::Account::StreamLease> RetainedLease{};
    };

    /**
     * @brief 为 TUIC 连接组装准入、转发和观测服务。
     * @param Services 按值传入的 QUIC 网络服务。
     * @param SourceIp 用于包会话报告的来源地址文本。
     * @return 持有服务句柄和回调的准入服务集合。
     */
    [[nodiscard]] auto BindServices(Prism::Contract::QuicBindingServices Services, std::string SourceIp)
        -> AdmissionServices;
} // namespace Prism::Tuic
