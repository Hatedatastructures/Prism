/**
 * @file PumpState.hpp
 * @brief Hysteria2 私有会话与 UDP 关联状态。
 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/DgramSess.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/multiple_exceptions.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Hysteria2
{
    /**
     * @brief 保存 Hysteria2 数据报转发和 UDP 关联状态。
     * @note 根状态在会话执行域更新；关联动作还须保持各自执行域串行。
     */
    struct DgramSess::PumpState final : std::enable_shared_from_this<PumpState>
    {
        /** @brief 同时保留的活动 UDP 关联上限。 */
        static constexpr std::size_t AssociationLimit = 64;
        /** @brief 每个关联的入站数据报排队上限。 */
        static constexpr std::size_t InputLimit = 16;
        /** @brief 配置允许的最大关联空闲期限。 */
        static constexpr auto MaximumIdleTimeout = std::chrono::seconds(60);
        /** @brief 单次地址解析等待上限。 */
        static constexpr auto ResolveTimeout = std::chrono::seconds(2);
        /** @brief 根输入结束后的关联收尾宽限。 */
        static constexpr auto TerminalGrace = std::chrono::seconds(2);
        /** @brief 以非阻塞发送唤醒等待者的控制信号。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 根执行域处理关联失败时采用的处置方式。 */
        enum class AssociationFailureAction : std::uint8_t
        {
            /** @brief 只记录失败并继续保留关联。 */
            Record,

            /** @brief 发布失败并唤醒根完成等待。 */
            Publish,

            /** @brief 发布失败并请求关闭根会话。 */
            Fail,
        };

        /** @brief 前向声明每条数据报关联的完整状态。 */
        struct PumpAssoc;

        /** @brief 保存 UDP 关联失败事件及其来源。 */
        struct AssociationFailureEvent final
        {
            /** @brief 根执行域应采取的失败处置。 */
            AssociationFailureAction Action;

            /** @brief 关联路径报告的首个相关失败。 */
            Prism::Fault::Failure Failure;

            /** @brief 需要根回执后继续收尾的关联；无回执时为空。 */
            std::shared_ptr<PumpAssoc> Source;
        };

        /**
         * @brief 将协议地址转换为转发目标。
         * @param Input 调用期间借用的协议地址。
         * @return 有效地址返回解码目标和端口；类型或主机编码无效时返回错误。
         */
        [[nodiscard]] static auto NetworkTarget(const Address& Input)
            -> std::expected<Prism::Network::Target, Prism::Fault::Failure>;

        /**
         * @brief 将协程异常转换为项目失败。
         * @param Error 待转换的异常；可拆分首个多重异常。
         * @return 转换后的失败；无法细分的异常使用通用转换结果。
         */
        [[nodiscard]] static auto ExceptionFailure(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 从关联执行域投递关闭结果到根执行域。
         * @param State 根状态弱引用，用于确认仍可投递。
         * @param Failure 关联关闭或取消记录的失败。
         * @param RetryCancellation 是否解除根关闭投递去重以便重试。
         * @note 投递成功不等待根执行域处理。
         */
        static auto PostAssociationFailure(std::weak_ptr<PumpState> State, Prism::Fault::Failure Failure,
            bool RetryCancellation) noexcept
            -> void;

        /**
         * @brief 仅在尚无失败时保存给定值。
         * @param[in,out] First 首个失败槽；成功时接收 Value。
         * @param Value 候选失败，已有失败时不覆盖。
         */
        static auto PreserveFirst(Prism::Fault::Failure& First, Prism::Fault::Failure Value) noexcept
            -> void;

        /**
         * @brief 检查关闭期间不应忽略的非取消失败。
         * @param Failure 待检查的失败。
         * @return 失败且不是 Canceled 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsUnexpectedFailure(const Prism::Fault::Failure& Failure) noexcept
            -> bool;

        /**
         * @brief 判断关联资源尚未物理排空时可重试的回执。
         * @param Failure 待检查的排空结果。
         * @return 错误为 WouldBlock 或 Blocked 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsRetryableDrainFailure(const Prism::Fault::Failure& Failure) noexcept
            -> bool;

        /**
         * @brief 判断关联任务失败是否需要上报。
         * @param Failure 待检查的失败。
         * @param Closing 关联是否已进入关闭路径。
         * @return 未关闭时成功和失败都报告；关闭后仅报告非取消失败。
         */
        [[nodiscard]] static auto ShouldReportFailure(const Prism::Fault::Failure& Failure,
            bool Closing) noexcept
            -> bool;

        /**
         * @brief 检查工厂是否返回实际数据报关联。
         * @param Value 关联工厂结果，调用期间借用。
         * @return 成功值中包含非空关联时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasAssociation(
            const std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>, Prism::Fault::Failure>&
                Value) noexcept
            -> bool;

        /**
         * @brief 区分控制信号的普通取消和真实错误。
         * @param Error 信号接收错误。
         * @return 非零且不是 operation_aborted 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsUnexpectedSignalError(const boost::system::error_code& Error) noexcept
            -> bool;

        /**
         * @brief 检查失败是否与调用方取消状态一致。
         * @param Failure 待检查的失败。
         * @param Cancellation 当前协程取消状态。
         * @return 失败为 Canceled 且取消状态非 none 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsCallerCancellation(const Prism::Fault::Failure& Failure,
            const Net::cancellation_state& Cancellation) noexcept
            -> bool;

        /**
         * @brief 判断无效数据报是否可跳过并继续接收。
         * @param Status 数据报解析状态。
         * @return 状态为 BadMessage 或 NeedMore 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsMalformedDatagram(Error Status) noexcept
            -> bool;

        /**
         * @brief 将接收终态转换为对会话有意义的失败。
         * @param Terminal 底层保存的读取终态；存在时优先。
         * @param Status 本次协议层接收状态。
         * @return 普通 EOF 或主动取消返回成功；其他终态转换为项目失败。
         */
        [[nodiscard]] static auto InputTerminalFailure(const std::optional<Prism::Fault::Failure>& Terminal,
            Error Status) noexcept
            -> Prism::Fault::Failure;

        /** @brief 保存数据报的目标、负载和会话编号。 */
        struct Packet final
        {
            /** @brief 数据报的目标协议地址。 */
            Address Target;

            /** @brief 拥有型 Hysteria2 数据报负载。 */
            DatagramPayload Payload;

            /** @brief 入站数据报标识的 UDP 关联编号。 */
            std::uint32_t SessionId{0};
        };

        /** @brief 离开发送作用域时统计未交付的数据报。 */
        struct PendingSend final
        {
            /**
             * @brief 借用发送所属的会话。
             * @param Session 须保持有效至本守卫销毁的会话。
             */
            explicit PendingSend(DgramSess& Session) noexcept : Owner(&Session)
            {
            }

            /** @brief 未交付时向借用会话登记一次异步丢弃。 */
            ~PendingSend()
            {
                if (!Delivered)
                    Owner->RecordAsyncDrop();
            }

            /** @brief 不拥有且须存活至本守卫销毁的会话。 */
            DgramSess* Owner;

            /** @brief 数据报是否已完整发送并计为交付。 */
            bool Delivered{false};
        };

        /**
         * @brief 创建根状态、数据报适配器、信号和执行域轮转位置。
         * @param Session 非空的宿主数据报会话，须覆盖根任务活动期。
         */
        explicit PumpState(std::shared_ptr<DgramSess> Session);

        /**
         * @brief 记录首个根失败并同步写入会话报告。
         * @param Failure 待记录的失败；成功值转换为 Blocked。
         */
        auto RememberFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录失败并首次唤醒完成和失败回调。
         * @param Failure 待发布的失败。
         */
        auto PublishFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 发布致命失败并请求关闭会话。
         * @param Failure 触发根关闭的失败。
         * @note 关闭请求投递成功不表示资源已退休。
         */
        auto Fail(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 非阻塞地唤醒控制信号。
         * @param Value 待发送空错误通知的信号。
         * @return try_send 未抛异常时成功；异常关闭信号后返回转换失败。
         */
        [[nodiscard]] static auto Notify(Signal& Value) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 请求停止单条关联。
         * @param Value 非空的关联状态。
         * @return 关闭输入和投递取消动作成功时返回成功；首个控制失败时返回错误。
         */
        [[nodiscard]] auto StopAssociation(const std::shared_ptr<PumpAssoc>& Value) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 封止全部关联、唤醒等待者并关闭失败事件队列。
         * @return 同步控制动作全部受理时成功；否则返回首个失败。
         * @note 成功不表示关联协程或资源已经退休。
         */
        [[nodiscard]] auto Stop() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 幂等地广播根输入结束并设置关联收尾期限。
         * @note 关闭输入和投递计时器唤醒失败会发布根失败。
         */
        auto FinishInput() noexcept
            -> void;

        /**
         * @brief 按会话编号创建或复用关联并提交一个数据报。
         * @param Value 按值移交给关联输入队列的数据报。
         * @note 达到关联或队列上限时增加丢弃计数并返回。
         */
        auto Submit(Packet Value)
            -> void;

        /**
         * @brief 非阻塞投递关联失败事件供根执行域处理。
         * @param Event 按值移交的处置、失败和可选来源。
         * @note 队列满时记录异步丢弃并唤醒来源的失败回执。
         */
        auto QueueAssociationFailure(AssociationFailureEvent Event) noexcept
            -> void;

        /**
         * @brief 从配置池或根执行域选择下一个可用关联执行域。
         * @return 选择成功时返回执行域；执行域池和根执行域均不可用时为空。
         */
        [[nodiscard]] auto SelectAssociationExecutor() noexcept
            -> std::optional<Net::any_io_executor>;

        /**
         * @brief 将关联协程完成事件投递回根执行域。
         * @param State 根状态共享 owner，按值保活至回调。
         * @param Value 已完成的关联共享 owner。
         * @param Error 协程完成异常；空值表示无异常。
         * @note 投递失败不递归发布，必要时调用直接失败回调。
         */
        static auto QueueAssociationCompletion(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value, std::exception_ptr Error) noexcept
            -> void;

        /**
         * @brief 在根执行域合并一次关联完成。
         * @param Value 已退栈的关联状态。
         * @param Error 关联协程完成异常；空值表示无异常。
         */
        auto FinishAssociation(const std::shared_ptr<PumpAssoc>& Value, std::exception_ptr Error) noexcept
            -> void;

        /**
         * @brief 从映射中删除确已退休且身份匹配的关联。
         * @param Value 要校验并擦除的关联状态。
         */
        auto EraseRetired(const std::shared_ptr<PumpAssoc>& Value) noexcept
            -> void;

        /**
         * @brief 判断根是否仍需等待关联收尾。
         * @return 输入未结束或仍有活动关联时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasPendingAssociations() const noexcept
            -> bool;

        /**
         * @brief 判断是否有关联的取消或关闭需要重试。
         * @return 任一关联标记 CancelRetryPending 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasCancellationRetry() const noexcept
            -> bool;

        /**
         * @brief 判断两层数据报载体是否均已退休。
         * @return Hysteria2 数据报与 QUIC adapter 活动均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AreCarriersRetired() const noexcept
            -> bool;

        /**
         * @brief 读取 Hysteria2 数据报并按会话编号提交。
         * @param State 根状态共享 owner，保活至读取循环结束。
         * @return 等待读取循环结束；退出时广播根输入完成。
         */
        [[nodiscard]] static auto ReceivePackets(std::shared_ptr<PumpState> State)
            -> Net::awaitable<void>;

        /**
         * @brief 保护根协程并把未处理异常映射为会话失败。
         * @param State 根状态共享 owner。
         * @param Task 按值移交并等待的根子任务。
         * @return 等待子任务退出；保护协程随后返回。
         */
        [[nodiscard]] static auto GuardRootTask(std::shared_ptr<PumpState> State, Net::awaitable<void> Task)
            -> Net::awaitable<void>;

        /**
         * @brief 保护单条关联协程并上报未处理异常。
         * @param State 根状态共享 owner。
         * @param Value 被保护的关联共享 owner。
         * @param Task 按值移交并等待的关联子任务。
         * @return 等待子任务退出；保护协程随后返回。
         */
        [[nodiscard]] static auto GuardAssociationTask(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value, Net::awaitable<void> Task)
            -> Net::awaitable<void>;

        /**
         * @brief 打开并并行运行一条关联的发送、双栈回复和空闲监视。
         * @param State 根状态共享 owner。
         * @param Value 关联共享 owner。
         * @return 等待关联子任务、失败回执和一次退休尝试结束。
         */
        [[nodiscard]] static auto RunAssociation(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value)
            -> Net::awaitable<void>;

        /**
         * @brief 从关联输入队列解析目标、发送数据并更新统计。
         * @param State 根状态共享 owner。
         * @param Value 提供 Socket、缓存和输入队列的关联。
         * @return 等待输入关闭、取消或发送路径要求退出。
         */
        [[nodiscard]] static auto SendPackets(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value)
            -> Net::awaitable<void>;

        /**
         * @brief 接收指定地址族的回复并通过 QUIC 分片发送。
         * @param State 根状态共享 owner。
         * @param Value 提供 Socket 和按地址族复用的 wire 缓冲。
         * @param Family 本协程负责的 IPv4 或 IPv6 回复。
         * @return 等待回复协程因关闭、取消或错误退出。
         */
        [[nodiscard]] static auto ReceiveReplies(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value, Prism::Contract::DatagramAddressFamily Family)
            -> Net::awaitable<void>;

        /**
         * @brief 在根执行域消费关联失败事件并执行记录、发布或关闭。
         * @param State 根状态共享 owner。
         * @return 等待失败队列关闭或根失败要求退出。
         */
        [[nodiscard]] static auto DrainAssociationFailures(std::shared_ptr<PumpState> State)
            -> Net::awaitable<void>;

        /**
         * @brief 在关联执行域监视活动期限和输入收尾期限。
         * @param State 根状态共享 owner。
         * @param Value 要监视并最终停止的关联。
         * @return 等待计时器唤醒、关闭或失败路径退出。
         */
        [[nodiscard]] static auto WatchIdle(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value)
            -> Net::awaitable<void>;

        /**
         * @brief 解析目标，数值地址命中缓存时不重复解析。
         * @param State 提供解析服务和根配置。
         * @param Value 接收数值地址缓存。
         * @param Target 按值移交的待解析协议地址。
         * @return 等待解析或两秒超时结束；成功交付 UDP 端点，失败交付首因。
         */
        [[nodiscard]] static auto Resolve(std::shared_ptr<PumpState> State,
            std::shared_ptr<PumpAssoc> Value, Address Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

        /**
         * @brief 等待根输入结束且全部关联协程退栈。
         * @param State 根状态共享 owner。
         * @return 等待状态变化；启动不确定时提前返回，末尾关闭失败事件队列。
         */
        [[nodiscard]] static auto WaitAssociations(std::shared_ptr<PumpState> State)
            -> Net::awaitable<void>;

        /**
         * @brief 等待会话完成唤醒，并检查取消、致命失败和重试状态。
         * @param State 根状态共享 owner。
         * @return 完成唤醒成功时成功；取消、失败或需重试时返回对应错误。
         */
        [[nodiscard]] static auto WaitCompletion(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 对当前仍非运行的关联执行一轮停止、排空和移除。
         * @param State 根状态共享 owner。
         * @return 本轮没有未完成关联时成功；Blocked 或具体排空失败时返回首因。
         */
        [[nodiscard]] static auto DrainRemaining(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 排空 Hysteria2 数据报载体及其 QUIC adapter。
         * @param State 根状态共享 owner。
         * @return 两层活动均退休时成功；控制未受理、排空失败或尚未退休时返回错误。
         */
        [[nodiscard]] static auto DrainCarriers(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 共享持有的宿主会话，须活到根状态退休。 */
        std::shared_ptr<DgramSess> Owner;
        /** @brief 把 QUIC 数据报提供者适配为底层数据报 carrier。 */
        std::shared_ptr<Prism::Quic::DgramLink> Adapter;
        /** @brief Hysteria2 UDP 编解码、分片和重组 carrier。 */
        std::shared_ptr<Dgram<>> Datagram;
        /** @brief 按 SessionId 保存的活动和待退休关联。 */
        std::unordered_map<std::uint32_t, std::shared_ptr<PumpAssoc>> Associations;
        /** @brief 关联执行域投向根执行域的有界失败事件队列。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code, AssociationFailureEvent)>
            AssociationFailures;
        /** @brief 关联创建、完成或输入收尾时唤醒根等待者。 */
        Signal Changed;
        /** @brief 根完成、致命失败或完成唤醒失败时唤醒 Drain。 */
        Signal Completed;
        /** @brief 关联执行域经根汇总的首个关闭失败。 */
        Prism::Fault::FailState ChildCloseFailure;
        /** @brief 根运行路径记录的首个致命失败。 */
        Prism::Fault::Failure Fatal{};
        /** @brief 根输入路径保留的终态失败。 */
        Prism::Fault::Failure InputFailure{};
        /** @brief 发送根完成唤醒失败时保留的首因。 */
        Prism::Fault::Failure CompletionWakeFailure{};
        /** @brief 已提交且尚未由 Completion 回调结清的关联数。 */
        std::size_t Running{0};
        /** @brief 提交异常后可能仍在运行、需要额外等待的关联数。 */
        std::size_t UnknownStarts{0};
        /** @brief 下一次关联执行域轮转选择的起始位置。 */
        std::size_t NextAssociationExecutor{0};
        /** @brief 根数据报输入是否已经结束。 */
        bool InputFinished{false};
        /** @brief 是否已经执行首次失败通知尝试。 */
        bool FailureNotified{false};
        /** @brief 当前是否处于 Stop 遍历关联的重入区间。 */
        bool Stopping{false};
        /** @brief Datagram 的取消和关闭控制是否均已受理。 */
        bool CarrierControlsAccepted{false};
        /** @brief 两层 carrier 活动是否已经排空并标记退休。 */
        bool CarriersRetired{false};
    };

} // namespace Prism::Hysteria2

#include "PumpAssoc.hpp"
