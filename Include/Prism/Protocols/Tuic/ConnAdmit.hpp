/**
 * @file ConnAdmit.hpp
 * @brief TUIC 单连接认证与流/数据报 admission 状态机
 * @details 一个实例管理一条 QUIC 连接的准入。 */
#pragma once

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Account/Credential.hpp>
#include <Prism/Account/Lease.hpp>
#include <Prism/Contract/Ingress/ReqMeta.hpp>
#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>
#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Executor/FatalState.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>
#include <Prism/Protocols/Tuic/Connection/Conn.hpp>
#include <Prism/Protocols/Tuic/Dgram.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include <Prism/Protocols/Tuic/AdmitSvc.hpp>

namespace Prism::Tuic
{
    /** @brief TUIC 数据报关联会话。 */
    class DgramSess;

    /** @brief 管理一条 TUIC 连接的认证、流租约和子任务。
     * @details 认证流和 exporter 就绪后启动认证。
     * @note 析构通常投递到连接 strand；投递抛出异常时在调用线程析构。 */
    class ConnAdmit final : public std::enable_shared_from_this<ConnAdmit>
    {
    public:
        /** @brief 冷构造 admission 与有界失败 owner。
         * @param Options 拥有型认证、executor 与会话配置。
         * @param Services 拥有型网络操作；协程由 admission 原 executor 等待退栈。
         * @return 成功 owner；非法配置返回 InvalidArgument，预留溢出或分配不足保留 ResourceUnavailable 原因。
         * @details 输入先预约再投递到连接执行域。 */
        [[nodiscard]] static auto Create(AdmissionOptions Options, AdmissionServices Services)
            -> std::expected<std::shared_ptr<ConnAdmit>, Prism::Fault::Failure>;

        /** @brief 销毁准入对象并尝试最终退休；断言当前位于准入执行域。 */
        ~ConnAdmit() noexcept;

        /** @brief 禁止复制连接准入对象。
         * @param 1 被禁止复制的对象。 */
        ConnAdmit(const ConnAdmit&) = delete;

        /** @brief 禁止复制赋值连接准入对象。
         * @param 1 被禁止复制的对象。
         * @return 此操作被禁用，不返回结果。 */
        auto operator=(const ConnAdmit&)
            -> ConnAdmit& = delete;

        /** @brief 接收原生单向认证流。
         * @param AuthStream 原生共享 provider，适配器只在预约交付到 admission executor 后创建。
         * @return 空句柄直接返回成功；非空时成功表示输入已预约，失败返回 Failure。
         * @note 预约成功不表示认证已完成；拒绝时原生流仍由 Native registry 持有。 */
        [[nodiscard]] auto OnUnidirectional(Prism::Quic::SharedStreamProvider AuthStream)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 接收 exporter，同一连接的重复通知会合并。
         * @param Exporter 移交的 exporter 函数。
         * @return 接纳或重复通知时成功，预约或投递失败时返回错误。 */
        [[nodiscard]] auto OnExporter(KeyingMaterialExporter Exporter)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 接收原生双向流。
         * @param Stream 共享持有的流提供者；空句柄直接忽略。
         * @return 成功表示已预约或输入为空，失败返回错误。
         * @note 预约成功不表示事件已处理；拒绝时原生流仍由 Native registry 持有。 */
        [[nodiscard]] auto OnBidirectional(Prism::Quic::SharedStreamProvider Stream)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 接收连接的数据报提供者。
         * @param Provider 共享持有的提供者；空句柄直接忽略。
         * @return 成功表示已预约、重复或输入为空；冲突或投递失败返回错误。 */
        [[nodiscard]] auto OnDatagram(Prism::Quic::SharedDatagramProvider Provider)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 请求原执行域关闭交付；不等待 I/O 退栈或 Native 关闭回执。 */
        auto Close()
            -> void;

        /** @brief 标记 Native 已关闭并请求执行域推进收尾；不表示资源已退休。 */
        auto OnClosed()
            -> void;

        /** @brief 在原执行域尝试排空认证、转发和数据报任务。
         * @return 等待排空尝试结束；成功无值，失败返回保留的错误。
         * @note 执行域不可调度时返回 Blocked；未完成资源留待同一 owner 重试。
         * @note 成功不表示已收到 Native 关闭回执或已释放账户租约。 */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 未完成输入交付或拒绝排空的预约上限；独立于 QUIC stream 总量与重用代次。 */
        static constexpr std::size_t MaxPendingInputs = 64U;
        /** @brief 复投索引沿用现有输入预算，并为去重关闭事件各留一槽。 */
        static constexpr std::size_t MaxRetryableInputDeliveries = MaxPendingInputs + 2U;
        /** @brief 区分连接准入输入、关闭请求与 Native 关闭回执。 */
        enum class InputKind : std::uint8_t;
        /** @brief 持有准入输入的排空预约和待处理计数。 */
        struct InputReservation;
        /** @brief 承载准入事件、关联资源及输入预约。 */
        struct InputEvent;
        /** @brief 保存被拒绝传输的排空结果及输入预约。 */
        struct RejectedDrainCompletion;
        /** @brief 管理准入输入的交付、重试与退休。 */
        class InDeliver;
        /** @brief 弱索引被拒收后可重投的输入交付。 */
        struct RetryableInputIndex;
        /** @brief 保存活动流的入站、出站、取消及配额状态。 */
        struct ActiveStream final
        {
            /** @brief 已准入流的共享入站连接。 */
            SharedConn Inbound{};
            /** @brief 拨号成功后保存的出站载体。 */
            Prism::SharedIoCarrier Outbound{};
            /** @brief 关闭时通知流任务的取消信号。 */
            std::shared_ptr<Net::cancellation_signal> Cancellation{};
            /** @brief 清理失败时保留的流配额租约。 */
            std::optional<Prism::Account::StreamLease> RetainedLease{};
        };
        /** @brief 记录活动控制载体的完成和退休状态。 */
        struct ActiveControl final
        {
            /** @brief 活动控制流载体。 */
            Prism::SharedIoCarrier Carrier;
            /** @brief 控制协程完成回调是否已到达。 */
            bool Finished{false};
            /** @brief 控制载体是否已由成功结果标记退休。 */
            bool Retired{false};
        };
        /** @brief 汇总流任务的执行、清理结果及保留的配额。 */
        struct StreamTaskResult;

        /** @brief 保存连接配置和服务，创建准入串行执行域。
         * @param Options 按值移交的连接配置。
         * @param Services 按值移交的网络服务端口。 */
        ConnAdmit(AdmissionOptions Options, AdmissionServices Services);

        /** @brief 认证流和 exporter 就绪后启动认证子任务。 */
        auto StartAuthentication()
            -> void;

        /** @brief 记录认证任务结果；异常时请求关闭，成功时归还子任务屏障。
         * @param Error 子协程的异常；非空时记录致命失败。 */
        auto FinishAuthentication(std::exception_ptr Error) noexcept
            -> void;

        /** @brief 关闭并排空认证连接及其底层载体。
         * @param Connection 按值持有的认证连接；为空时记录参数错误。
         * @return 等待排空尝试结束；成功无值，失败返回保留的错误。 */
        [[nodiscard]] auto CloseAndDrainAuthenticationConnection(std::shared_ptr<Conn<>> Connection)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 接纳认证流，或在认证且数据报活动时转为控制流。
         * @param AuthStream 按值移交的流载体。
         * @param Input 输入预约；拒绝时随载体交给排空任务。 */
        auto AdmitAuthentication(Prism::SharedIoCarrier AuthStream, InputReservation Input)
            -> void;

        /** @brief 认证前有界暂存双向流，认证后尝试启动；超过上限时转入拒绝排空。
         * @param Stream 按值移交的入站载体。
         * @param Input 按值移交的输入预约，拒绝时用于排空。 */
        auto AdmitStream(Prism::SharedIoCarrier Stream, InputReservation Input)
            -> void;

        /** @brief 暂存或启动数据报输入，拒绝关闭状态或冲突输入。
         * @param Provider 按值移交的数据报 provider。
         * @param Transport 按值移交的载体；为空时按 provider 创建适配器。
         * @param Input 输入预约；拒绝时随排空任务持有。 */
        auto AdmitDatagram(Prism::Quic::SharedDatagramProvider Provider, Prism::SharedIoCarrier Transport,
            InputReservation Input)
            -> void;

        /** @brief 为普通输入或拒绝载体排空预约计数与输入屏障。
         * @return 预约成功返回对象；达到上限或屏障拒绝进入返回空值。 */
        [[nodiscard]] auto ReserveInput() noexcept
            -> std::optional<InputReservation>;

        /** @brief 预约并投递准入输入事件。
         * @param Event 按值移交的输入事件。
         * @return 投递受理或无需交付时成功；预约或投递失败返回错误。
         * @note 成功不表示事件已处理或资源已退休。 */
        [[nodiscard]] auto DispatchInput(InputEvent Event)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 只登记已被原执行域明确拒收的交付；索引不拥有事件或预约。
         * @param Delivery 调用期间借用的交付对象。
         * @return 登记成功或无需登记时为 true；分配失败或无可用槽时为 false。 */
        [[nodiscard]] auto TrackRetryableInputDelivery(
            const std::shared_ptr<InDeliver>& Delivery) noexcept
            -> bool;

        /** @brief 清除已完成交付的复投索引；索引不拥有输入实物。
         * @param Delivery 调用期间借用的交付对象。 */
        auto RemoveRetryableInputDelivery(InDeliver& Delivery) noexcept
            -> void;

        /** @brief 在原 admission strand 重投真实拒收事件。
         * @return 本轮重投未出错时成功；存在未索引项或投递失败时返回错误。
         * @note 成功不表示输入已处理。 */
        [[nodiscard]] auto RetryRejectedInputDeliveries() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 为认证后的双向流获取账户流配额并启动追踪任务。
         * @param Stream 按值移交的入站载体。
         * @param Input 可选输入预约，拒绝时用于载体排空。
         * @note 配额不足时转入拒绝排空。 */
        auto StartStream(Prism::SharedIoCarrier Stream, std::optional<InputReservation> Input)
            -> void;

        /** @brief 为已认证连接启动数据报任务。
         * @param Provider 按值移交的数据报 provider。
         * @param Transport 按值移交的载体；为空时创建适配器。 */
        auto StartDatagram(Prism::Quic::SharedDatagramProvider Provider, Prism::SharedIoCarrier Transport)
            -> void;

        /** @brief 登记控制流并启动处理。
         * @param Carrier 按值移交的控制载体。
         * @param Input 输入预约；成功发起时由完成回调持有。
         * @note 活动控制流达到上限时转入拒绝排空。 */
        auto StartControl(Prism::SharedIoCarrier Carrier, InputReservation Input)
            -> void;

        /** @brief 记录控制任务完成并处理载体退休状态。
         * @param Id 连接内控制任务标识。
         * @param Exception 任务异常。
         * @param Result 任务和载体排空结果。
         * @note 失败时保留活动项；关闭遍历期间延迟擦除。 */
        auto FinishControl(std::uint64_t Id, std::exception_ptr Exception,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 记录流任务结果并处理其清理状态。
         * @param Id 连接内流任务标识。
         * @param Exception 任务异常。
         * @param Result 业务、清理及租约结果。
         * @note 清理失败时保留可用租约和活动项，并阻止子任务屏障成功排空。 */
        auto FinishStream(std::uint64_t Id, std::exception_ptr Exception, StreamTaskResult Result) noexcept
            -> void;

        /** @brief 处理数据报任务结果并推进连接关闭。
         * @param Provider 对应任务持有的 provider。
         * @param Exception 协程异常；非空时记录致命失败。
         * @param Result 任务和排空结果。 */
        auto FinishDatagram(const Prism::Quic::SharedDatagramProvider& Provider, std::exception_ptr Exception,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 将数据报协程的完成结果交给准入 owner。
         * @param Provider 按值持有的对应数据报 provider。
         * @param Error 协程抛出的异常；无异常时为空。
         * @param Result 协程交付的业务与清理结果。 */
        auto CompleteDatagram(Prism::Quic::SharedDatagramProvider Provider, std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 将 stream 业务失败交给观察端；回调异常被忽略。
         * @param Report 按值移交的业务失败报告。 */
        auto ObserveStreamFailure(StreamFailureReport Report) noexcept
            -> void;

        /** @brief 原 executor 收到 native 关闭后重试拒收并推进关闭。 */
        auto OnNativeClosedExecutor()
            -> void;

        /** @brief 在准入执行域请求取消并关闭活动载体；不等待其退休。 */
        auto CloseOnExecutor() noexcept
            -> void;

        /** @brief 活动排空且 owner 关闭受理后，按 Native 回执或最终析构状态释放租约。 */
        auto MaybeFinishClose() noexcept
            -> void;

        /** @brief 一次性释放账户租约及连接级服务材料；只由最终退休路径调用。 */
        auto ReleaseRetirement() noexcept
            -> void;

        /** @brief 尝试关闭并排空无法再交付的输入实物。
         * @return 等待逐项处理；失败返回错误并保留当前未提交输入。 */
        [[nodiscard]] auto DrainStoredInputs()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 为关闭时仍待认证/待准入的 carrier 建立独立退休任务。 */
        auto RetirePendingCarriers() noexcept
            -> void;

        /** @brief 启动载体排空任务，无法启动时保留载体。
         * @param Carrier 按值持有的载体；为空时不处理。 */
        auto RetireCarrier(Prism::SharedIoCarrier Carrier) noexcept
            -> void;

        /** @brief 处理载体排空结果并归还子任务预约。
         * @param Carrier 按值持有的待退休载体；失败时可能被保留。
         * @param Error 协程抛出的异常；无异常时为空。
         * @param Result 载体排空结果。 */
        auto FinishRetiringCarrier(Prism::SharedIoCarrier Carrier, std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 保存首个连接失败并请求 owner 关闭。
         * @param Failure 要记录的失败；成功值转换为 Blocked。 */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /** @brief 发布致命异常并阻止输入和子任务屏障成功排空。
         * @param Error 待发布的异常。 */
        auto RecordFatal(std::exception_ptr Error) noexcept
            -> void;

        /** @brief 判断生命周期失败能否在退休后忽略或重试。
         * @param Failure 待检查的结果。
         * @return 失败码为 Canceled、WouldBlock 或 Blocked 时为 true，否则为 false。 */
        [[nodiscard]] static auto IsRetryableLifecycleFailure(Prism::Fault::Failure Failure) noexcept
            -> bool;

        /** @brief 用新失败替换成功结果或可重试失败。
         * @param[in,out] Primary 已有结果，可能被替换。
         * @param Secondary 新观察到的失败；成功值不改变结果。 */
        static auto PreserveLifecycleFailure(std::expected<void, Prism::Fault::Failure>& Primary,
            Prism::Fault::Failure Secondary) noexcept
            -> void;

        /** @brief 归还预约并将失败输入放入有界保存槽。
         * @param Event 按值移交的输入；槽位不足时记录资源失败。 */
        auto StoreFailedInput(InputEvent Event) noexcept
            -> void;

        /** @brief 记录阻塞失败并保存未退休输入。
         * @param Event 按值移交的输入事件。 */
        auto RetainFailedInput(InputEvent Event) noexcept
            -> void;

        /** @brief 将未退休载体包装为失败输入保存。
         * @param Carrier 按值移交的载体；为空时不处理。 */
        auto RetainFailedCarrier(Prism::SharedIoCarrier Carrier) noexcept
            -> void;

        /** @brief 在准入执行域请求唯一 QUIC owner 关闭。
         * @return 请求受理或无需回调时成功；失败返回保留的首次错误。
         * @note 受理不表示 Native 已关闭。 */
        [[nodiscard]] auto RequestOwnerClose() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 使用已有输入预约排空被拒绝的载体。
         * @param Carrier 按值持有的载体；为空时不处理。
         * @param Input 随排空任务移交的输入预约。 */
        auto QueueRejectedTransmission(Prism::SharedIoCarrier Carrier, InputReservation Input)
            -> void;

        /** @brief 预约并排空被拒绝的载体；预约失败时保留载体。
         * @param Carrier 按值持有的载体；为空时不处理。 */
        auto QueueRejectedTransmission(Prism::SharedIoCarrier Carrier)
            -> void;

        /** @brief 处理拒绝载体的排空结果，必要时保留未退休输入。
         * @param Completion 按值移交的载体、预约、异常与排空结果。 */
        auto FinishRejectedTransmission(RejectedDrainCompletion Completion) noexcept
            -> void;

        /** @brief 尝试取消并关闭载体，不等待排空。
         * @param Carrier 同步借用的共享载体；为空时直接成功。
         * @return 两项操作均成功时成功，否则返回保留的失败。 */
        [[nodiscard]] auto CloseTransmission(const Prism::SharedIoCarrier& Carrier) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 按值持有载体并尝试取消、关闭及活动排空。
         * @param Carrier 待清理的共享载体；为空时直接成功。
         * @return 等待排空尝试结束；失败时返回保留的错误。
         * @note 缺少活动句柄且取消、关闭成功时也可能返回成功。 */
        [[nodiscard]] auto DrainTransmission(Prism::SharedIoCarrier Carrier)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 依次排空活动流及其底层和出站载体。
         * @param Id 连接内流任务标识。
         * @return 等待本轮排空；流不存在或排空失败时返回错误。 */
        [[nodiscard]] auto DrainStream(std::uint64_t Id)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 尝试排空认证流及等待准入的载体。
         * @return 等待本轮排空结束；失败时返回保留的错误。 */
        [[nodiscard]] auto DrainPendingCarriers()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 排空活动数据报会话及其载体。
         * @return 等待排空结束；会话或载体失败时返回错误。 */
        [[nodiscard]] auto DrainDatagramSession()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 逐个尝试排空已完成的控制载体。
         * @return 本轮调用均成功时成功；任务未完成或排空失败时返回错误。 */
        [[nodiscard]] auto DrainControls()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 执行认证并按结果启动待处理输入或关闭连接。
         * @return 等待认证和本次结果处理结束。 */
        [[nodiscard]] auto Authenticate()
            -> Net::awaitable<void>;

        /** @brief 执行流业务并排空对应载体。
         * @param Id 连接内流任务标识。
         * @param Connection 按值持有的入站连接。
         * @param StreamLease 按值持有的流配额租约。
         * @return 等待业务和清理尝试结束，返回失败信息及可能保留的租约。 */
        [[nodiscard]] auto ServeStream(std::uint64_t Id, SharedConn Connection,
            Prism::Account::StreamLease StreamLease)
            -> Net::awaitable<StreamTaskResult>;

        /** @brief 尝试流握手、拨号和转发。
         * @param Id 连接内流任务标识。
         * @param Connection 按值持有的入站连接。
         * @param StreamLease 借用父协程持有的租约；移交转发时转移所有权。
         * @return 等待本轮尝试结束；部分跳过分支返回成功，业务失败返回错误。 */
        [[nodiscard]] auto RunStream(std::uint64_t Id, SharedConn Connection,
            Prism::Account::StreamLease& StreamLease)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 运行数据报业务并排空其载体。
         * @param Provider 按值持有的数据报 provider。
         * @param Transport 按值持有的数据报载体。
         * @param Cancellation 按值持有的取消信号。
         * @return 等待业务和清理尝试结束；失败时返回错误。 */
        [[nodiscard]] auto ServeDatagrams(Prism::Quic::SharedDatagramProvider Provider,
            Prism::SharedIoCarrier Transport, std::shared_ptr<Net::cancellation_signal> Cancellation)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 运行并排空数据报会话。
         * @param Provider 按值移交的数据报 provider。
         * @param Transport 按值移交的数据报载体。
         * @return 等待会话运行及排空尝试；关闭时可直接成功，失败返回错误。 */
        [[nodiscard]] auto RunDatagrams(Prism::Quic::SharedDatagramProvider Provider,
            Prism::SharedIoCarrier Transport)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 处理控制流命令或超时，并排空控制载体。
         * @param Carrier 按值持有的控制流载体。
         * @return 等待处理及排空尝试结束；失败返回保留的错误。 */
        [[nodiscard]] auto ServeControl(Prism::SharedIoCarrier Carrier)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 准入事件及子任务使用的串行执行域。 */
        Net::strand<Net::any_io_executor> Executor_;
        /** @brief 连接认证、关闭回调及请求上下文。 */
        AdmissionOptions Options_;
        /** @brief 拨号、转发及数据报关联服务端口。 */
        AdmissionServices Services_;
        /** @brief 已接纳的认证流载体。 */
        Prism::SharedIoCarrier AuthStream_{};
        /** @brief 已交付的 TLS exporter。 */
        KeyingMaterialExporter Exporter_{};
        /** @brief 认证前等待准入的双向流载体。 */
        std::vector<Prism::SharedIoCarrier> PendingStreams_{};
        /** @brief 认证前等待启动的数据报 provider。 */
        Prism::Quic::SharedDatagramProvider PendingDatagram_{};
        /** @brief 等待启动的数据报载体。 */
        Prism::SharedIoCarrier PendingDatagramTransport_{};
        /** @brief 活动数据报 provider。 */
        Prism::Quic::SharedDatagramProvider ActiveDatagram_{};
        /** @brief 活动数据报会话的载体。 */
        Prism::SharedIoCarrier ActiveDatagramTransport_{};
        /** @brief 活动数据报关联会话。 */
        std::shared_ptr<DgramSess> DatagramSession_{};
        /** @brief 按连接内任务标识保存的活动流。 */
        std::unordered_map<std::uint64_t, ActiveStream> ActiveStreams_{};
        /** @brief 按连接内任务标识保存的活动控制流。 */
        std::unordered_map<std::uint64_t, ActiveControl> ActiveControls_{};
        /** @brief 关闭时通知数据报子任务的取消信号。 */
        std::shared_ptr<Net::cancellation_signal> DatagramCancellation_{};
        /** @brief 认证取得的账户租约；最终退休路径会显式释放。 */
        Prism::Account::AccountLease AccountLease_{};
        /** @brief 认证结果中的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 认证结果中的身份文本。 */
        std::string Identity_{};
        /** @brief 用于保留未能交付或退休输入实物的有界数组。 */
        std::unique_ptr<InputEvent[]> FailedInputs_{};
        /** @brief 失败输入登记次数；可能超过数组容量。 */
        std::atomic<std::size_t> FailedInputCount_{0};
        /** @brief 下一个待排空的失败输入槽位索引。 */
        std::atomic<std::size_t> FailedInputDrainIndex_{0};
        /** @brief 失败输入数组预留的槽位数。 */
        std::size_t FailedInputCapacity_{0};
        /** @brief 普通输入和拒绝载体排空占用的预约计数。 */
        std::atomic<std::size_t> PendingInputCount_{0};
        /** @brief 拒收发生前为空，不给正常输入增加 per-event 分配或全表扫描。 */
        std::atomic<std::shared_ptr<RetryableInputIndex>> RetryableInputIndex_{};
        /** @brief 弱索引分配失败时保留可重试项数，使 Drain typed fail 而不悬挂。 */
        std::atomic<std::size_t> UnindexedRetryCount_{0};
        /** @brief 关闭请求的去重与交付标记，不表示任务已退休。 */
        std::atomic<bool> CloseQueued_{false};
        /** @brief 每个底层连接关闭回执最多登记一次有界输入。 */
        std::atomic<bool> NativeClosedQueued_{false};
        /** @brief exporter 通知的去重标记，不表示已完成交付。 */
        std::atomic<bool> ExporterQueued_{false};
        /** @brief 已登记的数据报 provider，用于去重和冲突检测。 */
        std::atomic<std::shared_ptr<Prism::Quic::DatagramProvider>> DatagramInput_{};
        /** @brief 发布异常的共享致命状态。 */
        std::shared_ptr<Prism::Executor::FatalState> Fatal_;
        /** @brief 用于保留未退休输入交付对象的共享关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 向原执行域投递输入交付动作的 reaper。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
        /** @brief 下一次分配给活动流任务的连接内标识。 */
        std::uint64_t NextStreamId_{1};
        /** @brief 下一次分配给控制流任务的连接内标识。 */
        std::uint64_t NextControlId_{1};
        /** @brief exporter 是否已在准入执行域交付。 */
        bool ExporterReady_{false};
        /** @brief 认证任务是否已发起，不表示认证成功。 */
        bool AuthenticationStarted_{false};
        /** @brief 认证是否成功且已取得账户租约。 */
        bool Authenticated_{false};
        /** @brief 数据报任务完成回调是否已到达，不表示会话已退休。 */
        bool DatagramTaskFinished_{false};
        /** @brief 是否正在遍历并关闭控制流，防止期间擦除。 */
        bool ControlsClosing_{false};
        /** @brief 准入执行域是否已开始关闭。 */
        bool Closed_{false};
        /** @brief 最后 owner 析构时允许无 native close 回执完成本地最终化。 */
        bool Finalizing_{false};
        /** @brief 收到 Native close 回执；租约释放仍只在 admission executor 上执行。 */
        std::atomic<bool> NativeClosed_{false};
        /** @brief owner 关闭请求已受理或无需回调，不表示 Native 已关闭。 */
        bool CloseOwnerAccepted_{false};
        /** @brief 是否允许再次尝试此前失败的 owner 关闭请求。 */
        bool RetryOwnerClose_{false};
        /** @brief 尚未恢复的首次 owner 关闭失败。 */
        std::optional<Prism::Fault::Failure> OwnerCloseFailure_{};
        /** @brief 连接级已记录的首个失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 跟踪输入交付和拒绝载体排空的屏障。 */
        Prism::Lifecycle::DrainFence Inputs_;
        /** @brief 跟踪认证、流、数据报及载体退休任务的屏障。 */
        Prism::Lifecycle::DrainFence Children_;
    };
} // namespace Prism::Tuic
