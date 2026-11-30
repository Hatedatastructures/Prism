/**
 * @file State.hpp
 * @brief 拥有 QUIC stream ACK/FIN 状态与 datagram inbox 通知状态。
 * @details NativeConnection 保留 socket/CID/ngtcp2 owner；此处状态随单条 stream 或 datagram owner 退役。
 */

#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Quic/Native/Datagram/Inbox.hpp>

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
    class NativeConnection;
    class NativeStreamActivity;
    struct DatagramSendControl;

    /** @brief 区分尚在调用方等待的发送与已由连接接纳的队列包。 */
    enum class DatagramSendScope : std::uint8_t
    {
        ProviderOperation,
        AcceptedQueue
    };

    using DatagramWireBuffer = boost::container::small_vector<std::byte, 2048>;

    /** @brief cross-executor receive 的数据与控制事件类型。 */
    enum class CrossDatagramEventKind : std::uint8_t
    {
        Data,
        Cancel,
        Close
    };

    /** @brief 可通过有界 channel 持久排队的 cross receive 事件。 */
    struct CrossDatagramEvent final
    {
        [[nodiscard]] static auto MakeData(DatagramWireBuffer PayloadValue) -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Data;
            Result.Payload = std::move(PayloadValue);
            return Result;
        }

        [[nodiscard]] static auto MakeCancel(const std::uint64_t Generation) -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Cancel;
            Result.Generation = Generation;
            return Result;
        }

        [[nodiscard]] static auto MakeClose() -> CrossDatagramEvent
        {
            CrossDatagramEvent Result;
            Result.Kind = CrossDatagramEventKind::Close;
            return Result;
        }

        CrossDatagramEventKind Kind{CrossDatagramEventKind::Data};
        std::uint64_t Generation{0};
        DatagramWireBuffer Payload;
    };

    /** @brief listener producer 移交给 native executor 的完整 UDP 包所有权。 */
    struct OwnedIngressPacket final
    {
        boost::asio::ip::udp::endpoint Peer;
        std::vector<std::byte> Payload;
    };

    /** @brief ngtcp2 已开始验证、但尚未提交给 authoritative path 的拥有型端点。 */
    struct PathCandidate final
    {
        boost::asio::ip::udp::endpoint Local;
        boost::asio::ip::udp::endpoint Peer;
    };

    /** @brief 将 ngtcp2 回写的 native address 复制为无分配拥有型 UDP endpoint。 */
    [[nodiscard]] inline auto QuicEndpoint(const ngtcp2_addr& Address) noexcept
        -> std::optional<boost::asio::ip::udp::endpoint>
    {
        if (!Address.addr || Address.addrlen == 0U)
            return std::nullopt;
        boost::asio::ip::udp::endpoint Result;
        if (Address.addrlen > Result.capacity())
            return std::nullopt;
        try
        {
            std::memcpy(Result.data(), Address.addr, Address.addrlen);
            Result.resize(Address.addrlen);
        }
        catch (...)
        {
            return std::nullopt;
        }
        return Result;
    }

    /** @brief 单生产者/单消费者 UDP ingress 队列，同时限制包数与字节数。 */
    class PacketIngressQueue final
    {
    public:
        static constexpr std::size_t Capacity{64U};
        static constexpr std::size_t ByteLimit{128U * 1024U};

        [[nodiscard]] auto Push(const boost::asio::ip::udp::endpoint& Peer,
            std::span<const std::byte> Payload) -> bool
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
            Slot.Payload.assign(Payload.begin(), Payload.end());
            Bytes_.fetch_add(Slot.Payload.size(), std::memory_order_release);
            Head_.store(Head + 1U, std::memory_order_release);
            return true;
        }

        [[nodiscard]] auto Pop(OwnedIngressPacket& Value) noexcept -> bool
        {
            const auto Tail = Tail_.load(std::memory_order_relaxed);
            if (Tail == Head_.load(std::memory_order_acquire))
            {
                return false;
            }
            auto& Slot = Slots_[static_cast<std::size_t>(Tail % Capacity)];
            const auto Size = Slot.Payload.size();
            Value = std::move(Slot);
            Tail_.store(Tail + 1U, std::memory_order_release);
            Bytes_.fetch_sub(Size, std::memory_order_acq_rel);
            return true;
        }

        auto Seal() noexcept -> void
        {
            Accepting_.store(false, std::memory_order_release);
        }

        auto Clear() noexcept -> void
        {
            OwnedIngressPacket Value;
            while (Pop(Value))
            {
            }
        }

        [[nodiscard]] auto Size() const noexcept -> std::size_t
        {
            const auto Tail = Tail_.load(std::memory_order_acquire);
            const auto Head = Head_.load(std::memory_order_acquire);
            return static_cast<std::size_t>(Head - Tail);
        }

        [[nodiscard]] auto Bytes() const noexcept -> std::size_t
        {
            return Bytes_.load(std::memory_order_acquire);
        }

    private:
        std::array<OwnedIngressPacket, Capacity> Slots_{};
        std::atomic<std::uint64_t> Head_{0};
        std::atomic<std::uint64_t> Tail_{0};
        std::atomic<std::size_t> Bytes_{0};
        std::atomic<bool> Accepting_{true};
    };

    /** @brief 保留到 ACK 或 stream close 的传输字节。 */
    struct SentStreamData final
    {
        std::vector<std::byte> Bytes;
        std::uint64_t BeginOffset{0};
        std::uint64_t EndOffset{0};
        std::uint64_t AcknowledgedBytes{0};
        bool SubmissionComplete{false};
    };

    struct StreamWriteResult final
    {
        std::size_t Bytes{0};
        std::error_code Error{};
    };

    /** @brief 关闭状态可在外部执行器查询，写入仍由原 owner 串行执行。 */
    class AtomicClosedFlag final
    {
    public:
        explicit AtomicClosedFlag(const bool Value = false) noexcept : Value_(Value)
        {
        }
        [[nodiscard]] auto Load(const std::memory_order Order = std::memory_order_acquire) const noexcept
            -> bool
        {
            return Value_.load(Order);
        }
        auto Store(const bool Value, const std::memory_order Order = std::memory_order_release) noexcept
            -> void
        {
            Value_.store(Value, Order);
        }
        [[nodiscard]] operator bool() const noexcept
        {
            return Load();
        }
        auto operator=(const bool Value) noexcept -> AtomicClosedFlag&
        {
            Store(Value);
            return *this;
        }

    private:
        std::atomic<bool> Value_;
    };

    /** @brief 单条 QUIC stream 的接收、确认、半关闭与 reset 状态。 */
    struct StreamState final
    {
        StreamState(boost::asio::any_io_executor ExecutorValue, const std::int64_t StreamIdValue)
            : Executor(std::move(ExecutorValue)), Id(StreamIdValue), Notify(Executor, 1),
              FlowNotify(Executor, 1), FinAcknowledgedNotify(Executor, 1)
        {
        }

        boost::asio::any_io_executor Executor;
        std::int64_t Id;
        bool PeerInitiated{false};
        bool Unidirectional{false};
        bool StreamCreditReturned{false};
        boost::asio::experimental::channel<void(boost::system::error_code)> Notify;
        boost::asio::experimental::channel<void(boost::system::error_code)> FlowNotify;
        boost::asio::experimental::channel<void(boost::system::error_code)> FinAcknowledgedNotify;
        std::deque<std::vector<std::byte>> Received;
        std::size_t ReceivedOffset{0};
        std::deque<std::shared_ptr<SentStreamData>> SentBuffers;
        std::weak_ptr<NativeConnection> Owner;
        std::weak_ptr<NativeStreamActivity> Activity;
        std::atomic<bool> NativeTerminal{false};
        bool PeerFin{false};
        AtomicClosedFlag Closed{false};
        bool LocalWriteClosed{false};
        bool FinSubmitted{false};
        bool FinOffsetKnown{false};
        bool FinSenderDrained{false};
        bool FinAcknowledged{false};
        std::uint64_t SentOffset{0};
        std::uint64_t FinOffset{0};
        std::size_t PendingFlowWaiters{0U};
        std::size_t FlowWakeCount{0U};
        bool PeerReset{false};
        bool PeerStopSending{false};
        std::uint64_t PeerApplicationErrorCode{0};
        std::uint64_t PeerFinalSize{0};
        std::error_code PeerReadFailure{};
        std::error_code PeerWriteFailure{};
        Prism::Fault::Failure StreamCloseFailure{};
        Prism::Fault::Failure LocalWriteFailure{};
        bool Canceled{false};
    };

    /** @brief 在单 executor 上定向唤醒一条正在等待 stream credit 的 writer。 */
    [[nodiscard]] inline auto WakeStreamFlowWaiter(StreamState& State) noexcept -> std::size_t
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
        static constexpr std::size_t MaxBufferedDatagrams{64U};
        static constexpr std::size_t MaxCrossReceiveWaiters{64U};
        /** @brief 保留完整数据队列、当前控制唤醒和上一代 stale 控制令牌的容量。 */
        static constexpr std::size_t CrossEventCapacity{MaxBufferedDatagrams + 2U * MaxCrossReceiveWaiters};

        explicit DatagramState(boost::asio::any_io_executor ExecutorValue,
            boost::asio::any_io_executor ProtocolExecutorValue, DatagramInbox::Limits LimitsValue)
            : Executor(std::move(ExecutorValue)), ProtocolExecutor(std::move(ProtocolExecutorValue)),
              Notify(Executor, 1), Inbox(LimitsValue), CrossNotify(ProtocolExecutor, CrossEventCapacity),
              Outbound(Executor, 256)
        {
        }

        auto WakeCrossReceivers(const CrossDatagramEventKind Kind,
            const std::uint64_t Generation = 0U) noexcept -> void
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

        [[nodiscard]] auto TryQueueCrossDatagram(DatagramWireBuffer Payload) -> bool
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

        auto ReleaseCrossDatagram() noexcept -> void
        {
            CrossBufferedDatagrams.fetch_sub(1U, std::memory_order_seq_cst);
        }

        [[nodiscard]] auto RequeueCrossDatagram(DatagramWireBuffer Payload) -> bool
        {
            return CrossNotify.try_send(boost::system::error_code{},
                CrossDatagramEvent::MakeData(std::move(Payload)));
        }

        boost::asio::any_io_executor Executor;
        boost::asio::any_io_executor ProtocolExecutor;
        boost::asio::experimental::channel<void(boost::system::error_code)> Notify;
        DatagramInbox Inbox;
        std::atomic<std::size_t> CrossWaiters{0U};
        std::atomic<std::size_t> CrossBufferedDatagrams{0U};
        boost::asio::experimental::concurrent_channel<void(boost::system::error_code, CrossDatagramEvent)>
            CrossNotify;
        boost::asio::experimental::concurrent_channel<void(boost::system::error_code, DatagramWireBuffer)>
            Outbound;
        AtomicClosedFlag Closed{false};
        /** @brief 只取消代际变化前已挂起的操作，不污染后续请求。 */
        std::atomic<std::uint64_t> CancelGeneration{0};
        /** @brief 由执行器串行访问；节点由各发送协程持有并在退出前摘除。 */
        DatagramSendControl* ActiveSends{nullptr};
    };
} // namespace Prism::Quic::Detail
