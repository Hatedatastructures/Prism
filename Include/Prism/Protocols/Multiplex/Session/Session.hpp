/**
 * @file Session.hpp
 * @brief 多路复用会话的类型契约和共享状态。
 */

#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Framing.hpp>
#include <Prism/Protocols/Multiplex/Stream/Handle.hpp>
#include <Prism/Protocols/Multiplex/Stream/SessionBridge.hpp>
#include <Prism/Protocols/Multiplex/Types.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Mux
{
    namespace Detail
    {
        struct FrameWriteResult;
    }

    /**
     * @class Session
     * @brief 多路复用会话（共享框架，模板注入帧构建与解析策略）。
     * @tparam C 帧构建与解析策略（FrameCodec concept）。
     * @tparam Memory 会话内存策略（默认 8KB Arena；下发给流句柄）。
     * @note 同步状态在会话执行器上串行访问；除 Close 外，调用方须保持会话存活至成员协程结束。
     */
    template <typename C, Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Session : public SessionBridge,
                    public Prism::Executor::ClosingResource,
                    public std::enable_shared_from_this<Session<C, Memory>>
    {
    private:
        /** @brief 记录关闭协程提交与完成回调丢失的状态。 */
        enum class CloseLaunchState : std::uint8_t
        {
            /** @brief 当前没有正在提交的关闭协程。 */
            Idle,
            /** @brief 正在提交关闭协程。 */
            Submitting,
            /** @brief 提交期间完成回调被销毁。 */
            Dropped
        };
        /**
         * @brief 在会话执行器上等待并取出入向流。
         * @return 下一个流句柄，取消或结束时返回空指针。
         */
        auto AcceptOnExecutor()
            -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>;

        /** @brief 唤醒流发送窗口等待者的通知通道。 */
        using FlowNotify = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 保存会话发送、接收窗口及流控通知。 */
        struct FlowState
        {
            /** @brief 当前可预约的发送窗口字节数。 */
            std::uint64_t SendWindow{0};
            /** @brief 当前可接收的窗口字节数。 */
            std::uint64_t ReceiveWindow{0};
            /** @brief 已消费但尚未通告的接收额度字节数。 */
            std::uint64_t PendingReceiveCredit{0};
            /** @brief 唤醒等待发送窗口的协程。 */
            std::shared_ptr<FlowNotify> Notify{};
        };

        /** @brief 唯一 writer 队列中的帧请求。 */
        struct WriteRequest;

    public:
        /** @brief 构建与解析策略定义的帧头类型。 */
        using FrameType = typename C::FrameType;

        /** @brief 对外暴露的内存策略类型。 */
        using MemoryType = Memory;

        /// @brief 创建会话并尝试启动帧循环。
        /// @param Raw 按值持有的底层载体，不可为空。
        /// @param Options 调用期间借用并复制的会话配置。
        /// @return Raw 为空时返回空指针；任务登记失败时返回的会话可能已关闭。
        static auto Create(SharedIoTransport Raw, const SessionOptions& Options)
            -> std::shared_ptr<Session<C, Memory>>;

        /// @brief 打开本地流并写入 OPEN。
        /// @return 写入成功返回流句柄；失败、会话不可用或对端停止接受新流时返回空指针。
        auto OpenStream()
            -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>;

        /// @brief 并发接收入向流，每条流只交付一次。
        /// @return 返回排队的流句柄；收到取消请求或会话不可用时返回空指针。
        /// @note 会话终止会唤醒全部等待者，单次异步等待的异常可传播。
        auto AcceptStream()
            -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>;

        /// @brief 将流数据拆帧并写入底层载体。
        /// @param StreamId 目标流标识。
        /// @param Data 待写入数据，须保持有效且不变至协程完成。
        /// @return 写入结果；失败前可能已有部分帧写出。
        /// @note 取消等待不表示已经排队的帧写入已退出。
        auto PushData(std::uint32_t StreamId, std::span<const std::uint8_t> Data)
            -> Net::awaitable<ProtocolEc> override;

        /// @brief 发送 FIN。
        /// @param StreamId 目标流标识。
        /// @return 等待发送结束并返回协议错误码；成功时无错误。
        /// @note 异步取消或等待异常可传播。
        auto SendFin(std::uint32_t StreamId)
            -> Net::awaitable<ProtocolEc> override;

        /// @brief 尝试发送 RST。
        /// @param StreamId 目标流标识。
        /// @return 等待发送尝试结束；载体关闭或写入失败时不返回错误。
        /// @note 异步取消或等待异常可传播。
        auto SendRst(std::uint32_t StreamId)
            -> Net::awaitable<void> override;

        /// @brief 从会话流表移除流并解除会话引用。
        /// @param StreamId 目标流标识；流不存在时不操作。
        auto RemoveStream(std::uint32_t StreamId)
            -> void override;

        /// @brief 查询会话是否打开。
        /// @return 会话未关闭且底层载体打开时返回 true，否则返回 false。
        [[nodiscard]] auto IsOpen() const
            -> bool override;

        /// @brief 归还流消费的接收预算，并按策略排队窗口更新。
        /// @param StreamId 消费数据的流标识。
        /// @param Bytes 已消费或释放的字节数。
        /// @note 调用方不得重复归还同一批字节。
        auto OnStreamRxConsumed(std::uint32_t StreamId, std::size_t Bytes) noexcept
            -> void override;

        /// @brief 回收流消费完毕的接收缓冲以供帧循环复用。
        /// @param Buffer 已消费完毕的载荷缓冲。
        auto RecycleRxBuffer(std::vector<std::uint8_t>&& Buffer) noexcept
            -> void override;

        /// @brief 获取会话执行器。
        /// @return 执行器副本。
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /// @brief 查询会话流表的条目数。
        /// @return 流表中的条目数；关闭会话后条目可能尚未移除。
        [[nodiscard]] auto StreamCount() const
            -> std::size_t;

        /// @brief 关闭并等待本会话任务及底层载体的真实退休。
        /// @return 等待关闭与排空；返回首个失败，物理退休情况由 IsRetired 查询。
        /// @details 取消或失败后保留关闭 owner 供重试。
        /// @note 并发等待者共享退休回执。外层负责各 child 的活动排空。
        auto Close()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /// @brief 在原 executor 请求最终关闭；成功只表示命令已接管，不表示活动已退休。
        /// @return 已退休、已在途或投递成功时成功；否则返回失败并保留 owner 供重试。
        auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /// @brief 请求或重试会话退休。
        auto RequestRetirement() noexcept -> void override;
        /// @brief 查询物理退休回执。
        [[nodiscard]] auto IsRetired() const noexcept -> bool override;
        /// @brief 查询关闭任务是否已标记为不可投递。
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;
        /// @brief 查询是否支持依赖资源重试。
        [[nodiscard]] auto SupportsDependentRetry() const noexcept -> bool override;
        /** @brief 标记一次 AcceptStream 取消，并请求取消底层挂起操作。 */
        auto Cancel() -> void;
        /// @brief 获取会话的任务登记器。
        [[nodiscard]] auto Tasks() const noexcept -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>;

    private:
        /// @brief 检查构建与解析策略是否启用流控。
        /// @return 启用为 true，否则为 false。
        [[nodiscard]] static constexpr auto UsesFlowControl() noexcept
            -> bool;

        /// @brief 查询策略的初始流控窗口。
        /// @return 初始窗口字节数；未提供时为零。
        [[nodiscard]] static constexpr auto InitialFlowWindow() noexcept
            -> std::uint64_t;

        /// @brief 为本地流初始化窗口。
        /// @param StreamId 本地流标识。
        auto InitializeLocalFlow(std::uint32_t StreamId)
            -> void;

        /// @brief 按入向开流帧初始化窗口。
        /// @param Frame 同步借用的帧头。
        auto InitializeIncomingFlow(const FrameType& Frame)
            -> void;

        /// @brief 移除流控状态并唤醒其等待者。
        /// @param StreamId 流标识。
        auto RemoveFlow(std::uint32_t StreamId)
            -> void;

        /** @brief 唤醒所有流控窗口等待者。 */
        auto WakeFlowWaiters() noexcept
            -> void;

        /// @brief 增加流发送窗口并通知等待者。
        /// @param StreamId 流标识。
        /// @param Delta 增加的字节数。
        auto AddSendWindow(std::uint32_t StreamId, std::uint32_t Delta)
            -> void;

        /// @brief 归还未使用的发送窗口。
        /// @param StreamId 流标识。
        /// @param Delta 待归还字节数，按 uint32 上限截取。
        auto ReturnSendWindow(std::uint32_t StreamId, std::size_t Delta)
            -> void;

        /// @brief 预约流发送窗口。
        /// @param StreamId 流标识。
        /// @param Requested 请求字节数。
        /// @return 实际预约字节数；流控状态缺失时为零。
        [[nodiscard]] auto ReserveSendWindow(std::uint32_t StreamId, std::size_t Requested)
            -> std::size_t;

        /// @brief 等待流发送窗口。
        /// @param StreamId 流标识。
        /// @return 等待结束后可发送或未启用流控为 true，流消失或会话关闭为 false。
        /// @note 异步取消或等待异常可传播。
        [[nodiscard]] auto WaitForSendWindow(std::uint32_t StreamId)
            -> Net::awaitable<bool>;

        /// @brief 增加流接收窗口。
        /// @param StreamId 流标识。
        /// @param Delta 增加的字节数。
        auto IncreaseReceiveWindow(std::uint32_t StreamId, std::uint32_t Delta)
            -> void;

        /// @brief 向流交付接收数据。
        /// @param Handle 同步借用的流句柄。
        /// @param Payload 同步借用的载荷。
        /// @return 交付或无需处理为 true，预算、窗口或入队失败为 false。
        [[nodiscard]] auto DeliverRx(const std::shared_ptr<StreamHandle<Memory>>& Handle,
            std::span<const std::uint8_t> Payload)
            -> bool;

        /// @brief 以拥有型载荷交付流数据。
        /// @param Handle 同步借用的流句柄。
        /// @param Payload 成功入队时移交的载荷。
        /// @return 交付或无需处理为 true，预算、窗口或入队失败为 false。
        [[nodiscard]] auto DeliverRxOwned(const std::shared_ptr<StreamHandle<Memory>>& Handle,
            std::vector<std::uint8_t>&& Payload)
            -> bool;

        /// @brief 将帧加入唯一 writer 队列。
        /// @param Frame 移交的帧字节。
        /// @param[out] ErrorCode 接收拒绝原因或清零。
        /// @param Options 控制预算余量及完成等待标记。
        /// @return 请求节点；会话关闭或预算不足时为空，并分别写入 BrokenPipe 或 BadLength。
        auto EnqueueWrite(std::vector<std::uint8_t> Frame, ProtocolEc& ErrorCode,
            Detail::WriteOptions Options = {})
            -> std::shared_ptr<WriteRequest>;

        /// @brief 入队帧并等待写入结果。
        /// @param Frame 按值接管的帧。
        /// @param AllowControlSlack 为 true 时为控制/终止帧保留有界附加预算。
        /// @return 等待完成后返回写入错误码；取消等待可抛异常，已入队请求仍由 writer 持有。
        auto RawWrite(std::vector<std::uint8_t> Frame, bool AllowControlSlack = false)
            -> Net::awaitable<ProtocolEc>;

        /// @brief 经已接管的数据面写完整帧。
        /// @param Buffer 借用的帧字节，须有效且不变至协程完成。
        /// @return 等待写入结束并返回协议错误及终态。
        /// @note 等待时抛出的异常可传播。
        [[nodiscard]] auto WriteFrameSteady(std::span<const std::uint8_t> Buffer)
            -> Net::awaitable<Detail::FrameWriteResult>;

        /// @brief 经已接管的数据面精确读取。
        /// @param Buffer 借用的可写缓冲，须有效至协程完成。
        /// @return 等待读取结束并返回字节数与同次终态。
        /// @note 等待时抛出的异常可传播。
        [[nodiscard]] auto ReadFrameBytes(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /// @brief 入队固定大小帧并等待写入。
        /// @tparam Size 帧字节数。
        /// @param Frame 按值接收的帧。
        /// @return 等待写入结束并返回错误码；取消等待可抛异常。
        template <std::size_t Size>
        auto RawWrite(std::array<std::uint8_t, Size> Frame)
            -> Net::awaitable<ProtocolEc>;

        /// @brief 处理开流帧和附带数据。
        /// @param Frame 同步借用的帧头。
        /// @param Payload 同步借用的载荷。
        auto DispatchOpen(const FrameType& Frame, std::span<const std::uint8_t> Payload)
            -> void;

        /// @brief 向现有流交付数据或按策略隐式开流。
        /// @param Frame 同步借用的帧头。
        /// @param Payload 同步借用的载荷。
        auto DispatchData(const FrameType& Frame, std::span<const std::uint8_t> Payload)
            -> void;

        /// @brief 查询被拒绝的流标识。
        /// @param StreamId 流标识。
        /// @return 已登记为 true，否则为 false。
        [[nodiscard]] auto IsRejectedStream(std::uint32_t StreamId) const noexcept
            -> bool;

        /// @brief 登记被拒绝的入向流并排队 RST。
        /// @param StreamId 流标识。
        auto RejectIncomingStream(std::uint32_t StreamId)
            -> void;

        /// @brief 移除被拒绝流的记录。
        /// @param StreamId 流标识；不存在时无操作。
        auto ForgetRejectedStream(std::uint32_t StreamId) noexcept
            -> void;

        /// @brief 创建会话状态并复制配置。
        /// @param Raw 按值接管的非空载体。
        /// @param Options 同步借用并复制的配置。
        Session(SharedIoTransport Raw, const SessionOptions& Options);

        /** @brief 登记并启动帧读取任务；登记失败时结束会话并请求关闭载体。 */
        auto Start()
            -> void;

        /** @brief 数据面就绪且无 writer 时启动写任务。 */
        auto StartWriter()
            -> void;

        /// @brief 最多交付一次写请求结果并归还预算。
        /// @param Request 同步借用的请求句柄。
        /// @param ErrorCode 同步借用的写入结果。
        auto CompleteWriteRequest(const std::shared_ptr<WriteRequest>& Request, const ProtocolEc& ErrorCode)
            -> void;

        /// @brief 结束队列中的待写请求。
        /// @param ErrorCode 同步借用的失败结果。
        auto FailPendingWrites(const ProtocolEc& ErrorCode)
            -> void;

        /// @brief 串行消费待写队列。
        /// @return 等待队列处理结束或写入失败后退出。
        auto WriteLoop()
            -> Net::awaitable<void>;

        /// @brief 读取、解析并分发帧。
        /// @return 等待读循环退出；读取或处理异常可传播。
        auto FrameLoop()
            -> Net::awaitable<void>;

        /// @brief 在会话执行域处理控制帧。
        /// @param Frame 本次调用期间借用的帧头。
        /// @return 已处理控制帧时返回 true，普通流帧返回 false。
        [[nodiscard]] auto HandleControl(const FrameType& Frame)
            -> bool;

        /// @brief 保留控制帧失败并请求关闭底层载体。
        /// @param Failure 交付给现有流的失败原因。
        /// @param ErrorCode 交付给排队写请求的错误码。
        auto FailControl(Prism::Fault::Failure Failure, const ProtocolEc& ErrorCode)
            -> void;

        /// @brief 按帧类型分发控制或流事件。
        /// @param Frame 同步借用的帧头。
        /// @param Payload 同步借用的载荷。
        auto Dispatch(const FrameType& Frame, std::span<const std::uint8_t> Payload)
            -> void;

        /// @brief 分发拥有型 DATA/FIN，其他帧交给 Dispatch。
        /// @param Frame 同步借用的帧头。
        /// @param Payload 按右值传入的载荷。
        auto DispatchOwned(const FrameType& Frame, std::vector<std::uint8_t>&& Payload)
            -> void;

        /**
         * @brief 分配符合本端角色奇偶性的流标识。
         * @return 新标识；流数已满或标识耗尽时为零。
         */
        auto AllocateId()
            -> std::uint32_t;

        /**
         * @brief 检查流标识的奇偶性是否属于对端。
         * @param Id 待检查的标识。
         * @return 奇偶匹配为 true，否则为 false。
         */
        [[nodiscard]] auto IsPeerStreamId(std::uint32_t Id) const noexcept
            -> bool;

        /**
         * @brief 关闭会话状态并通知流及等待者。
         * @param ReadTerminal 交付给流的读取终态。
         * @param PendingError 交付给排队写请求的错误。
         */
        auto Teardown(Prism::Fault::Failure ReadTerminal = {},
            const ProtocolEc& PendingError = make_error_code(Error::BrokenPipe))
            -> void;

        /** @brief 持有会话并提交关闭操作。 */
        struct CloseCommand;

        /** @brief 保活会话并处理关闭操作的完成状态。 */
        struct CloseCompletion;

        /**
         * @brief 关闭并排空会话与底层载体。
         * @param Self 保活的会话。
         * @return 等待本轮关闭结束；成功或首个失败由结果交付。
         */
        [[nodiscard]] static auto CloseSession(std::shared_ptr<Session> Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取会话的关闭回执。
         * @return 已记录的首个失败或成功。
         */
        [[nodiscard]] auto CloseReceipt() const noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 将关闭异常映射为故障。
         * @param Error 待映射的异常，可为空。
         * @return 类型化故障。
         */
        [[nodiscard]] static auto CloseException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure;

        /** @brief 在会话执行域启动或完成退休流程。 */
        auto StartRetirement() noexcept
            -> void;

        /**
         * @brief 记录退休失败并保留会话以供重试。
         * @param Failure 失败原因。
         */
        auto FailRetirement(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 在执行域推进 teardown、取消及载体关闭。
         * @return 载体已受理关闭为 true，否则为 false。
         */
        [[nodiscard]] auto CloseOnExecutor() noexcept
            -> bool;

        /** @brief 在执行域请求取消底层 I/O 并唤醒等待者。 */
        auto CancelRawOnExecutor() noexcept
            -> void;

        /** @brief 在执行域解除流的会话引用并清空流表。 */
        auto RetireStreamsOnExecutor() noexcept
            -> void;

        /**
         * @brief 最多一次归还写请求预算。
         * @param Request 同步借用的请求句柄；可为空。
         */
        auto ReleasePendingWriteBudget(const std::shared_ptr<WriteRequest>& Request) noexcept
            -> void;

        /** @brief 以协议故障结束会话并请求关闭底层载体。 */
        auto ProtocolErrorTeardown()
            -> void;

        /**
         * @brief 接管数据面并运行帧循环。
         * @param Self 保活的会话。
         * @return 等待数据面准备和帧循环退出。
         */
        static auto RunFrame(std::shared_ptr<Session> Self)
            -> Net::awaitable<void>;

        /**
         * @brief 运行唯一 writer。
         * @param Self 保活的会话。
         * @return 等待写循环退出。
         */
        static auto RunWriter(std::shared_ptr<Session> Self)
            -> Net::awaitable<void>;

        /** @brief 向会话执行域投递底层 I/O 取消请求。 */
        auto CancelRaw() noexcept
            -> void;

        /**
         * @brief 派生流任务上下文。
         * @param Id 流标识。
         * @return 继承会话身份并携带流标识的上下文。
         */
        [[nodiscard]] auto TaskContextForStream(std::uint32_t Id) const noexcept
            -> Prism::Lifecycle::TaskContext;

        /** @brief 回收前保活真实 executor。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 底层传输。 */
        SharedIoTransport Raw_;
        /** @brief 会话选项。 */
        SessionOptions Opt_;
        /** @brief 会话执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 协议拥有的 frame、writer 和 FIN 任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        /** @brief 失败时保存原关闭 owner。 */
        std::shared_ptr<Prism::Executor::CloseStore> Closing_;
        /** @brief 父任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity_{};
        /** @brief 新流通知。 */
        Net::experimental::channel<void(boost::system::error_code)> AcceptNotify_;
        /** @brief 唤醒常驻 writer 协程的通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> WriterWake_;
        /** @brief 流表。 */
        boost::unordered_flat_map<std::uint32_t, std::shared_ptr<StreamHandle<Memory>>> Streams_;
        /** @brief 入向流队列。 */
        std::deque<std::shared_ptr<StreamHandle<Memory>>> Incoming_;
        /** @brief 唯一 writer 队列。 */
        std::deque<std::shared_ptr<WriteRequest>> PendingWrites_;
        /** @brief 可复用的写请求池。 */
        std::vector<std::shared_ptr<WriteRequest>> FreeWriteRequests_;
        /** @brief 可复用的收发帧缓冲池。 */
        Detail::FrameBufferPool Pools_;
        /** @brief 每流发送和接收窗口。 */
        boost::unordered_flat_map<std::uint32_t, FlowState> Flow_;
        /** @brief 有界记录已拒绝流，丢弃 RST 在途前的数据。 */
        std::vector<std::uint32_t> RejectedStreams_;
        /** @brief 下一个流 ID 候选。 */
        std::uint32_t NextId_{0};
        /** @brief 32 位流 ID 已耗尽。 */
        bool StreamIdExhausted_{false};
        /** @brief 会话接收队列当前总字节数。 */
        std::size_t SessionRxBytes_{0};
        /** @brief 当前未完成写请求总字节数。 */
        std::size_t PendingWriteBytes_{0};
        /** @brief 会话已关闭。 */
        bool SessionClosed_{false};
        /** @brief 对端已停止接受本端新建流。 */
        bool PeerGoaway_{false};
        /** @brief 本执行域已接管唯一关闭动作。 */
        bool CloseStarted_{false};
        /** @brief 原传输已接管最终关闭命令。 */
        bool RawCloseAccepted_{false};
        /** @brief 流表已切断反向 owner 并清空。 */
        bool StreamsRetired_{false};
        /** @brief 退休请求是否在途。 */
        std::atomic_bool RetirementPending_{false};
        /** @brief 是否已完成物理退休。 */
        std::atomic_bool Retired_{false};
        /** @brief 关闭任务是否不可投递。 */
        std::atomic_bool DispatchUnavailable_{false};
        /** @brief 关闭协程提交时的完成回调状态。 */
        std::atomic<CloseLaunchState> CloseLaunch_{CloseLaunchState::Idle};
        /** @brief 关闭过程跨执行域的首个失败。 */
        Prism::Fault::FailState CloseFailure_;
        /** @brief Accept 是否已被取消。 */
        bool Canceled_{false};
        /** @brief writer 协程是否已运行。 */
        bool WriterRunning_{false};
        /** @brief TLS 数据面接管租约。 */
        std::shared_ptr<Prism::Transport::ByteStream> Plane_;
        /** @brief 数据面接管是否已完成初始化。 */
        bool PlaneReady_{false};
    };

} // namespace Prism::Mux
