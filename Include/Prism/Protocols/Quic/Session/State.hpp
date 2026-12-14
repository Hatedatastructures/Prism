/**
 * @file State.hpp
 * @brief 拥有 QUIC stream ACK/FIN 状态与 datagram inbox 通知状态。
 * @details 状态分别对应单条流或包。
 * @note socket、CID 和 ngtcp2 由 QuicSession 持有。
 * @note 流与包状态由相关 owner 共享，释放全部引用后销毁。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Quic/Session/PathState.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/container/small_vector.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <ngtcp2/ngtcp2.h>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    class QuicSession;
    class StreamAction;
    struct DatagramSendControl;

    /** @brief 连接与预约对象共享的无值异步通知通道。 */
    using NotifyChannel = boost::asio::experimental::channel<void(boost::system::error_code)>;

    /** @brief 发布原生 QUIC 握手成功或失败结果的通道。 */
    using HandshakeChannel = boost::asio::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 区分尚在调用方等待的发送与已由连接接纳的队列包。 */
    enum class DatagramSendScope : std::uint8_t
    {
        /** @brief 调用方仍在等待的发送操作。 */
        ProviderOperation,
        /** @brief 连接已接纳的队列包。 */
        AcceptedQueue
    };

    /** @brief 存放包 wire 字节的小缓冲。 */
    using DatagramWireBuffer = boost::container::small_vector<std::byte, 2048>;

    /** @brief cross-executor receive 的数据与控制事件类型。 */
    enum class CrossDatagramEventKind : std::uint8_t
    {
        /** @brief 包内容。 */
        Data,
        /** @brief 指定代次的取消通知。 */
        Cancel,
        /** @brief 关闭通知。 */
        Close
    };

    /** @brief 可通过有界 channel 持久排队的 cross receive 事件。 */
    struct CrossDatagramEvent final
    {
        /**
         * @brief 创建数据事件。
         * @param PayloadValue 按值移入的载荷。
         * @return 拥有载荷的数据事件。
         */
        [[nodiscard]] static auto MakeData(DatagramWireBuffer PayloadValue)
            -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Data;
            Result.Payload = std::move(PayloadValue);
            return Result;
        }

        /**
         * @brief 创建取消控制事件。
         * @param Generation 取消代次。
         * @return 携带代次的取消事件。
         */
        [[nodiscard]] static auto MakeCancel(const std::uint64_t Generation)
            -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Cancel;
            Result.Generation = Generation;
            return Result;
        }

        /**
         * @brief 创建关闭控制事件。
         * @return 关闭事件。
         */
        [[nodiscard]] static auto MakeClose()
            -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Close;
            return Result;
        }

        /** @brief 事件类型。 */
        CrossDatagramEventKind Kind{CrossDatagramEventKind::Data};
        /** @brief 取消事件携带的代次。 */
        std::uint64_t Generation{0};
        /** @brief 数据事件拥有的载荷。 */
        DatagramWireBuffer Payload;
    };

    /** @brief listener producer 移交给 native executor 的完整 UDP 包所有权。 */
    struct OwnedIngressPacket final
    {
        /** @brief 接收包时记录的对端地址。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 移交给消费者的 UDP 包字节。 */
        std::vector<std::byte> Payload;
    };

    /** @brief 单生产者/单消费者 UDP ingress 队列，同时限制包数与字节数。 */
    class PacketIngressQueue final
    {
    public:
        /** @brief 最多保留的包数。 */
        static constexpr std::size_t Capacity{512U};
        /** @brief 最多保留的载荷字节数。 */
        static constexpr std::size_t ByteLimit{2048U * 1024U};

        /**
         * @brief 从唯一生产者复制并提交一个 UDP 包。
         * @param Peer 包的对端地址。
         * @param Payload 同步借用的包内容。
         * @return 入队返回 true；封止、空包或超出容量限制时返回 false。
         */
        [[nodiscard]] auto Push(const boost::asio::ip::udp::endpoint& Peer,
            std::span<const std::byte> Payload)
            -> bool
        {
            if (!Accepting_.load(std::memory_order_acquire) || Payload.empty() || Payload.size() > ByteLimit)
            {
                return false;
            }
            const auto Head = Head_.load(std::memory_order_relaxed);
            const auto Tail = Tail_.load(std::memory_order_acquire);
            if (Head - Tail >= Capacity)
            {
                return false;
            }
            const auto Queued = Bytes_.load(std::memory_order_acquire);
            if (Queued > ByteLimit || Payload.size() > ByteLimit - Queued)
            {
                return false;
            }

            auto& Slot = Slots_[static_cast<std::size_t>(Head % Capacity)];
            Slot.Peer = Peer;
            if (Slot.Payload.capacity() > 4096U && Payload.size() <= 2048U)
            {
                std::vector<std::byte> Compact;
                Compact.reserve(2048U);
                Slot.Payload.swap(Compact);
            }
            Slot.Payload.assign(Payload.begin(), Payload.end());
            Bytes_.fetch_add(Slot.Payload.size(), std::memory_order_release);
            Head_.store(Head + 1U, std::memory_order_release);
            return true;
        }

        /**
         * @brief 从唯一消费者取出一个包并交换复用的载荷缓冲。
         * @param[in,out] Value 接收移出的包并归还旧缓冲容量供后续槽位复用；队列为空时不改变。
         * @return 取到包返回 true，队列为空时返回 false。
         */
        [[nodiscard]] auto Pop(OwnedIngressPacket& Value) noexcept
            -> bool
        {
            const auto Tail = Tail_.load(std::memory_order_relaxed);
            if (Tail == Head_.load(std::memory_order_acquire))
            {
                return false;
            }
            auto& Slot = Slots_[static_cast<std::size_t>(Tail % Capacity)];
            const auto Size = Slot.Payload.size();
            Value.Peer = Slot.Peer;
            Value.Payload.swap(Slot.Payload);
            Slot.Payload.clear();
            Tail_.store(Tail + 1U, std::memory_order_release);
            Bytes_.fetch_sub(Size, std::memory_order_acq_rel);
            return true;
        }

        /** @brief 停止接纳新包；已进入 Push 的生产者仍可能完成提交。 */
        auto Seal() noexcept
            -> void
        {
            Accepting_.store(false, std::memory_order_release);
        }

        /** @brief 由消费者移除当前队列中的包并释放槽位缓冲。 */
        auto Clear() noexcept
            -> void
        {
            OwnedIngressPacket Value;
            while (Pop(Value))
            {
            }
            for (auto& Slot : Slots_)
            {
                std::vector<std::byte>{}.swap(Slot.Payload);
            }
        }

        /**
         * @brief 查询队列包数快照。
         * @return 观察到的包数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            const auto Tail = Tail_.load(std::memory_order_acquire);
            const auto Head = Head_.load(std::memory_order_acquire);
            return static_cast<std::size_t>(Head - Tail);
        }

        /**
         * @brief 查询队列载荷大小快照。
         * @return 观察到的字节数。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::size_t
        {
            return Bytes_.load(std::memory_order_acquire);
        }

    private:
        /** @brief 生产者和消费者共享的固定容量槽位。 */
        std::array<OwnedIngressPacket, Capacity> Slots_{};
        /** @brief 生产者已发布的下一个写入序号（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::uint64_t> Head_{0};
        /** @brief 消费者已释放的下一个读取序号（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::uint64_t> Tail_{0};
        /** @brief 已入队载荷的字节数快照（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::size_t> Bytes_{0};
        /** @brief 是否继续接纳新的生产者提交。 */
        alignas(64) std::atomic<bool> Accepting_{true};
    };

    /** @brief 保留到 ACK 或 stream close 的传输字节。 */
    struct SentStreamData final
    {
        /** @brief 供 ngtcp2 持续借用的拥有型字节。 */
        std::vector<std::byte> Bytes;
        /** @brief 此缓冲已提交区间的起始流偏移。 */
        std::uint64_t BeginOffset{0};
        /** @brief 此缓冲已提交区间的结束流偏移，不含该位置。 */
        std::uint64_t EndOffset{0};
        /** @brief 已确认的区间字节数。 */
        std::uint64_t AcknowledgedBytes{0};
        /** @brief 对此缓冲的提交过程是否已结束。 */
        bool SubmissionComplete{false};
    };

    /** @brief 一次流写入的接纳进度和错误。 */
    struct StreamWriteResult final
    {
        /** @brief 已接纳的字节数。 */
        std::size_t Bytes{0};
        /** @brief 写入错误；部分接纳时也可能非空。 */
        std::error_code Error{};
    };

    /** @brief 关闭状态可在外部执行器查询，写入仍由原 owner 串行执行。 */
    class AtomicClosedFlag final
    {
    public:
        /** @brief 以指定值初始化关闭标志。 */
        explicit AtomicClosedFlag(const bool Value = false) noexcept : Value_(Value)
        {
        }

        /**
         * @brief 读取关闭状态。
         * @param Order 原子读取使用的内存序。
         * @return 已关闭返回 true，否则返回 false。
         */
        [[nodiscard]] auto Load(const std::memory_order Order = std::memory_order_acquire) const noexcept
            -> bool
        {
            return Value_.load(Order);
        }

        /**
         * @brief 保存关闭状态。
         * @param Value 要保存的关闭状态。
         * @param Order 原子写入使用的内存序。
         */
        auto Store(const bool Value, const std::memory_order Order = std::memory_order_release) noexcept
            -> void
        {
            Value_.store(Value, Order);
        }

        /**
         * @brief 按默认内存序读取关闭状态。
         * @return 已关闭返回 true，否则返回 false。
         */
        [[nodiscard]] operator bool() const noexcept
        {
            return Load();
        }

        /**
         * @brief 按默认内存序更新关闭状态。
         * @param Value 要保存的关闭状态。
         * @return 当前标志对象的引用。
         */
        auto operator=(const bool Value) noexcept -> AtomicClosedFlag&
        {
            Store(Value);
            return *this;
        }

    private:
        /** @brief 以原子变量保存的关闭标记。 */
        std::atomic<bool> Value_;
    };

    /** @brief 单条 QUIC stream 的接收、确认、半关闭与 reset 状态。 */
    struct StreamState final
    {
        /**
         * @brief 创建流状态及其通知通道。
         * @param ExecutorValue 流状态和通道使用的执行器。
         * @param StreamIdValue 此流的 QUIC 标识。
         */
        StreamState(boost::asio::any_io_executor ExecutorValue, const std::int64_t StreamIdValue)
            : Executor(std::move(ExecutorValue)), Id(StreamIdValue), Notify(Executor, 1),
              FlowNotify(Executor, 1), FinAcknowledgedNotify(Executor, 1)
        {
        }

        /**
         * @brief 记录对端停止发送时的确认状态和写入错误。
         * @param ApplicationErrorCode 对端携带的应用错误码。
         * @details 在连接执行器上、释放发送缓冲前调用。
         */
        auto RecordPeerStop(std::uint64_t ApplicationErrorCode) noexcept -> void;

        /**
         * @brief 区分半关闭时的对端取消与流错误。
         * @return 保留原生错误，取消不表示本端 FIN 已确认。
         * @details 仅用于半关闭，不用于数据写入。
         */
        [[nodiscard]] auto PeerShutdownFailure() const noexcept -> Prism::Fault::Failure;

        /** @brief 处理流字节或 FIN 确认并回收已完成缓冲。 */
        auto AcknowledgeSentData(std::uint64_t Offset, std::uint64_t DataLength)
            -> void;

        /** @brief 流状态及通知通道使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 此流的 QUIC 标识。 */
        std::int64_t Id;
        /** @brief 此流是否由对端发起。 */
        bool PeerInitiated{false};
        /** @brief 此流是否为单向流。 */
        bool Unidirectional{false};
        /** @brief 对端发起流的额度是否已归还。 */
        bool StreamCreditReturned{false};
        /** @brief 接收数据或流状态变化的通知。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> Notify;
        /** @brief 等待流控额度的写入通知。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> FlowNotify;
        /** @brief FIN 确认或流终止的通知。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> FinAcknowledgedNotify;
        /** @brief 尚未交付读取方的接收字节块。 */
        std::deque<std::vector<std::byte>> Received;
        /** @brief 接收队首字节块的已读取偏移。 */
        std::size_t ReceivedOffset{0};
        /** @brief 等待确认或流关闭的发送缓冲。 */
        std::deque<std::shared_ptr<SentStreamData>> SentBuffers;
        /** @brief 指向原生连接 owner 的弱引用。 */
        std::weak_ptr<QuicSession> Owner;
        /** @brief 指向流生命周期对象的弱引用。 */
        std::weak_ptr<StreamAction> Activity;
        /** @brief 原生流或连接是否已到达终态。 */
        std::atomic<bool> NativeTerminal{false};
        /** @brief 是否收到对端发送方向的 FIN。 */
        bool PeerFin{false};
        /** @brief 是否记录流已关闭。 */
        AtomicClosedFlag Closed{false};
        /** @brief 本端写入方向是否已关闭。 */
        bool LocalWriteClosed{false};
        /** @brief 本端 FIN 是否已提交给原生连接。 */
        bool FinSubmitted{false};
        /** @brief 本端 FIN 的流偏移是否已确定。 */
        bool FinOffsetKnown{false};
        /** @brief 本端 FIN 的发送排空是否已完成。 */
        bool FinSenderDrained{false};
        /** @brief 本端 FIN 是否已获对端确认。 */
        bool FinAcknowledged{false};
        /** @brief 已经提交的发送流字节偏移。 */
        std::uint64_t SentOffset{0};
        /** @brief 已提交 FIN 所对应的流偏移。 */
        std::uint64_t FinOffset{0};
        /** @brief 等待流控额度的写入操作数。 */
        std::size_t PendingFlowWaiters{0U};
        /** @brief 成功投递的流控唤醒次数。 */
        std::size_t FlowWakeCount{0U};
        /** @brief 是否收到对端的流重置。 */
        bool PeerReset{false};
        /** @brief 是否收到对端的停止发送请求。 */
        bool PeerStopSending{false};
        /** @brief 对端以零错误码停止发送前，已有非空负载且已全部确认。 */
        bool PeerStoppedAfterDelivery{false};
        /** @brief 对端流控制事件携带的应用错误码。 */
        std::uint64_t PeerApplicationErrorCode{0};
        /** @brief 对端重置流时声明的最终字节数。 */
        std::uint64_t PeerFinalSize{0};
        /** @brief 对端重置接收方向时保存的读取错误。 */
        std::error_code PeerReadFailure{};
        /** @brief 对端要求停止发送时保存的写入错误。 */
        std::error_code PeerWriteFailure{};
        /** @brief 流关闭过程保留的失败原因。 */
        Prism::Fault::Failure StreamCloseFailure{};
        /** @brief 本端写入或半关闭过程保留的失败原因。 */
        Prism::Fault::Failure LocalWriteFailure{};
        /** @brief 供流读取检查并清除的取消标志。 */
        bool Canceled{false};
    };

    /**
     * @brief 在流执行器上尝试唤醒一个等待额度的写入操作。
     * @param State 待通知的流状态。
     * @return 成功投递时返回 1，否则返回 0。
     */
    [[nodiscard]] inline auto WakeStreamFlowWaiter(StreamState& State) noexcept
        -> std::size_t
    {
        if (State.PendingFlowWaiters == 0U)
            return 0U;
        if (!State.FlowNotify.try_send(boost::system::error_code{}))
            return 0U;
        ++State.FlowWakeCount;
        return 1U;
    }

    /** @brief 单个 datagram provider 的 executor 通知与有界 inbox。 */
    struct DatagramState final
    {
        /** @brief 跨执行器接收事件可缓存的包数上限。 */
        static constexpr std::size_t MaxBufferedDatagrams{256U};
        /** @brief 跨执行器接收操作的等待者上限。 */
        static constexpr std::size_t MaxCrossReceiveWaiters{64U};
        /** @brief 保留完整数据队列、当前控制唤醒和上一代 stale 控制令牌的容量。 */
        static constexpr std::size_t CrossEventCapacity{MaxBufferedDatagrams + 2U * MaxCrossReceiveWaiters};

        /**
         * @brief 创建包状态与有界通知通道。
         * @param ExecutorValue 原生连接使用的执行器。
         * @param ProtocolExecutorValue 协议接收包使用的执行器。
         * @param LimitsValue 本地包收件箱的容量限制。
         */
        explicit DatagramState(boost::asio::any_io_executor ExecutorValue,
            boost::asio::any_io_executor ProtocolExecutorValue, DgramInbox::Limits LimitsValue)
            : Executor(std::move(ExecutorValue)), ProtocolExecutor(std::move(ProtocolExecutorValue)),
              Notify(Executor, 1), Inbox(LimitsValue), CrossNotify(ProtocolExecutor, CrossEventCapacity),
              Outbound(Executor, 512)
        {
        }

        /**
         * @brief 尽力向跨执行器接收等待者投递取消或关闭事件。
         * @param Kind 控制事件类型；数据事件不触发通知。
         * @param Generation 取消事件携带的代次。
         * @note 投递异常被忽略，调用不保证每个等待者均已唤醒。
         */
        auto WakeCrossReceivers(const CrossDatagramEventKind Kind,
            const std::uint64_t Generation = 0U) noexcept
            -> void
        {
            if (Kind == CrossDatagramEventKind::Data)
                return;
            try
            {
                const auto Waiters = CrossWaiters.load(std::memory_order_seq_cst);
                if (Waiters == 0U)
                    return;
                if (Kind == CrossDatagramEventKind::Cancel)
                {
                    (void)CrossNotify.try_send_n(Waiters, boost::system::error_code{},
                        CrossDatagramEvent::MakeCancel(Generation));
                }
                else if (Kind == CrossDatagramEventKind::Close)
                {
                    (void)CrossNotify.try_send_n(Waiters, boost::system::error_code{},
                        CrossDatagramEvent::MakeClose());
                }
            }
            catch (...)
            {
            }
        }

        /**
         * @brief 预约容量并尝试排队跨执行器接收的包。
         * @param Payload 按值接收的包内容。
         * @return 入队成功返回 true；容量不足或通道未接纳返回 false。
         * @note 通道投递异常会在归还预约后继续传播。
         */
        [[nodiscard]] auto TryQueueCrossDatagram(DatagramWireBuffer Payload)
            -> bool
        {
            auto Buffered = CrossBufferedDatagrams.load(std::memory_order_relaxed);
            while (Buffered < MaxBufferedDatagrams)
            {
                if (CrossBufferedDatagrams.compare_exchange_weak(Buffered, Buffered + 1U,
                        std::memory_order_seq_cst, std::memory_order_relaxed))
                {
                    try
                    {
                        if (CrossNotify.try_send(boost::system::error_code{},
                                CrossDatagramEvent::MakeData(std::move(Payload))))
                        {
                            return true;
                        }
                    }
                    catch (...)
                    {
                        ReleaseCrossDatagram();
                        throw;
                    }
                    ReleaseCrossDatagram();
                    return false;
                }
            }
            return false;
        }

        /**
         * @brief 归还一个跨执行器包的缓存计数。
         * @note 调用方须持有尚未归还的包预约。
         */
        auto ReleaseCrossDatagram() noexcept
            -> void
        {
            CrossBufferedDatagrams.fetch_sub(1U, std::memory_order_seq_cst);
        }

        /**
         * @brief 将已有预约的包重新放入跨执行器通道。
         * @param Payload 按值接收的待重新排队包。
         * @return 通道接纳时返回 true，否则返回 false。
         * @note 此操作不改变缓存计数。
         */
        [[nodiscard]] auto RequeueCrossDatagram(DatagramWireBuffer Payload)
            -> bool
        {
            return CrossNotify.try_send(boost::system::error_code{},
                CrossDatagramEvent::MakeData(std::move(Payload)));
        }

        /** @brief 原生连接和本地收件箱使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 协议侧包接收使用的执行器。 */
        boost::asio::any_io_executor ProtocolExecutor;
        /** @brief 同执行器包接收通知。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> Notify;
        /** @brief 同执行器包接收的有界收件箱。 */
        DgramInbox Inbox;
        /** @brief 已登记的跨执行器接收等待者数。 */
        std::atomic<std::size_t> CrossWaiters{0U};
        /** @brief 跨执行器接收中已预约的包数。 */
        std::atomic<std::size_t> CrossBufferedDatagrams{0U};
        /** @brief 跨执行器接收的数据和控制事件通道。 */
        boost::asio::experimental::concurrent_channel<void(boost::system::error_code, CrossDatagramEvent)>
            CrossNotify;
        /** @brief 交给原生连接发送的包通道。 */
        boost::asio::experimental::concurrent_channel<void(boost::system::error_code, DatagramWireBuffer)>
            Outbound;
        /** @brief 包提供者是否已关闭。 */
        AtomicClosedFlag Closed{false};
        /** @brief 只取消代际变化前已挂起的操作，不污染后续请求。 */
        std::atomic<std::uint64_t> CancelGeneration{0};
        /** @brief 由执行器串行访问；节点由各发送协程持有并在退出前摘除。 */
        DatagramSendControl* ActiveSends{nullptr};
    };
} // namespace Prism::Quic::Detail
