#pragma once

/**
 * @file HolCommon.hpp
 * @brief 定义 HOL 回归共享的观察类型和短流辅助。
 */

#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>

#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

#include "../../../../Protocols/Transport/Quic/EngLoop/LoopHelp.hpp"

namespace
{
    /** @brief 简化 HOL 回归中的边界类型引用。 */
    namespace Boundary = Prism::Boundary;

    /** @brief 简化 HOL 回归中的契约类型引用。 */
    namespace Contract = Prism::Contract;

    /** @brief 简化 HOL 回归中的 QUIC 类型引用。 */
    namespace Quic = Prism::Quic;

    /** @brief 共享 UDP 端点、套接字和协议类型。 */
    using Udp = Net::ip::udp;

    /** @brief 记录门控时刻和保持时长的稳定时钟。 */
    using Clock = std::chrono::steady_clock;

    /** @brief 标识 HOL 场景中的对端或未知来源。 */
    enum class PeerKind : std::uint8_t
    {
        /** @brief 来源不对应已知测试对端。 */
        Unknown,

        /** @brief 用于阻塞接收路径的连接 A 对端。 */
        A,

        /** @brief 用于验证并行接收路径的连接 B 对端。 */
        B,
    };

    /** @brief 标识 HOL 场景中可供等待的事件。 */
    enum class HolEvent : std::uint8_t
    {
        /** @brief 连接 A 的读门控开始保持接收处理。 */
        AGateStarted,

        /** @brief 连接 A 的读门控结束保持。 */
        AGateReleased,

        /** @brief B 服务端已收到数据包。 */
        BReceived,

        /** @brief B 服务端已接纳数据包。 */
        BAccepted,

        /** @brief B 服务端已完成回显。 */
        BEcho,

        /** @brief B 服务端数据报提供者已就绪。 */
        BServerDatagramReady,

        /** @brief B 的短流流程已完成。 */
        BShortStreamDone,

        /** @brief 数据报分发器拒绝了输入。 */
        DispatcherRejected,

        /** @brief A 连接关闭通知已完成。 */
        AClosed,

        /** @brief B 连接关闭通知已完成。 */
        BClosed,

        /** @brief B 的回显循环已停止。 */
        BEchoLoopStopped,
    };

    /** @brief 标识需要观察线程身份的测试执行域。 */
    enum class ThreadSlot : std::size_t
    {
        /** @brief 控制与路由执行域。 */
        Control,

        /** @brief A 的 QUIC 所有者执行域。 */
        AOwner,

        /** @brief B 的 QUIC 所有者执行域。 */
        BOwner,

        /** @brief A 的 QUIC 协议执行域。 */
        AProtocol,

        /** @brief B 的 QUIC 协议执行域。 */
        BProtocol,

        /** @brief A 的数据包接收回调执行域。 */
        AReceive,

        /** @brief B 的数据包接收回调执行域。 */
        BReceive,

        /** @brief 线程标识数组所需的槽位数。 */
        Count,
    };

    /** @brief 在测试线程间传递 HOL 事件的并发通道。 */
    using SignalBus = Net::experimental::concurrent_channel<void(boost::system::error_code, HolEvent)>;

    /** @brief 标识短流测试已经完成的协议步骤。 */
    enum class ShortStreamPhase : std::uint8_t
    {
        /** @brief 尚未创建单向流。 */
        Open,

        /** @brief 正在写入短流负载。 */
        Write,

        /** @brief 正在请求写方向半关闭。 */
        Shutdown,

        /** @brief 正在等待 FIN 写入确认。 */
        Acknowledgement,

        /** @brief 已收到 FIN 写入确认。 */
        Complete
    };

    /** @brief 保存短流 FIN 确认、关闭和退休的阶段与结果。 */
    struct ShortStreamResult final
    {
        /** @brief 当前完成到短流步骤。 */
        ShortStreamPhase Phase{ShortStreamPhase::Open};

        /** @brief 打开、半关闭或确认阶段的失败。 */
        Prism::Fault::Failure Failure{};

        /** @brief 负载写入返回的原生错误码。 */
        std::error_code WriteError{};

        /** @brief 负载写入返回的字节数。 */
        std::size_t Written{0};

        /** @brief 开始等待 FIN 确认前流是否已关闭。 */
        bool ClosedBeforeAck{false};

        /** @brief 启动 FIN 确认等待后流是否已关闭。 */
        bool ClosedAfterAckStart{false};

        /** @brief FIN 确认等待结束后流是否已关闭。 */
        bool ClosedAfterAck{false};

        /** @brief FIN 确认结束后活动对象是否已经退休。 */
        bool RetiredAfterAck{false};

        /** @brief 场景是否已判定为超时。 */
        bool TimedOut{false};

        /** @brief 场景是否已判定为完成。 */
        bool Completed{false};
    };

    /**
     * @brief 把已知对端映射到双元素场景数组的位置。
     * @param Kind 对端标识。
     * @return A 返回 0；未知值和 B 均返回 1。
     */
    [[nodiscard]] constexpr auto Index(const PeerKind Kind) noexcept
        -> std::size_t
    {
        if (Kind == PeerKind::A)
        {
            return 0U;
        }
        return 1U;
    }

    /**
     * @brief 以非阻塞方式向事件通道发送测试事件。
     * @param Events 保持有效的共享事件通道。
     * @param Event 要发送的事件值。
     * @details 通道已满或关闭时静默丢弃。
     */
    inline auto Signal(const std::shared_ptr<SignalBus>& Events, const HolEvent Event) noexcept
        -> void
    {
        (void)Events->try_send(boost::system::error_code{}, Event);
    }

    /**
     * @brief 依次执行短流打开、写入、半关闭和 FIN 确认。
     * @param ClientValue 须保持有效至等待结束的 QUIC 客户端。
     * @param Events 用于发布完成事件的共享通道。
     * @param Result 接收各阶段状态和结果的共享对象。
     * @return 全部步骤成功时返回 true；任一步失败时记录可用结果并返回 false。
     * @details 底层取消或异常不在此处捕获。
     */
    inline auto RunShortStream(Quic::Client& ClientValue, std::shared_ptr<SignalBus> Events,
        std::shared_ptr<ShortStreamResult> Result)
        -> Net::awaitable<bool>
    {
        auto Opened = co_await ClientValue.OpenUnidirectionalStream();
        if (!Opened)
        {
            Result->Failure = Opened.error();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Write;
        auto Stream = std::move(*Opened);
        const std::array<std::byte, 1> Payload{std::byte{0x5A}};
        std::error_code Error;
        const auto Written = co_await Stream->Write(Payload, Error);
        Result->Written = Written;
        Result->WriteError = Error;
        if (Error || Written != Payload.size())
        {
            (void)Stream->Close();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Shutdown;
        const auto Shutdown = co_await Stream->ShutdownWrite();
        if (!Shutdown)
        {
            Result->Failure = Shutdown.error();
            (void)Stream->Close();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Acknowledgement;
        Result->ClosedBeforeAck = Stream->IsClosed();
        auto Ack = Stream->WaitForWriteAcknowledgement();
        Result->ClosedAfterAckStart = Stream->IsClosed();
        const auto Acknowledged = co_await std::move(Ack);
        Result->ClosedAfterAck = Stream->IsClosed();
        Result->RetiredAfterAck = Stream->Activity()->IsRetired();
        (void)Stream->Close();
        if (!Acknowledged)
        {
            Result->Failure = Acknowledged.error();
            co_return false;
        }
        Result->Phase = ShortStreamPhase::Complete;
        Signal(Events, HolEvent::BShortStreamDone);
        co_return true;
    }

    /**
     * @brief 生成用于诊断输出的线程标识文本。
     * @param Id 要格式化的线程标识。
     * @return 空标识返回 unset，否则返回标准流生成的文本。
     */
    [[nodiscard]] inline auto ThreadText(const std::thread::id Id)
        -> std::string
    {
        if (Id == std::thread::id{})
        {
            return "unset";
        }
        std::ostringstream Text;
        Text << Id;
        return Text.str();
    }

    /** @brief 在线程间同步记录和读取测试线程标识。 */
    struct ThreadObservation final
    {
        /**
         * @brief 在互斥保护下记录指定执行域的线程标识。
         * @param Slot 要更新的线程槽位。
         * @param Id 当前执行域观察到的线程标识。
         */
        auto Record(const ThreadSlot Slot, const std::thread::id Id)
            -> void
        {
            const auto Position = static_cast<std::size_t>(Slot);
            std::lock_guard Lock{Mutex_};
            Threads_[Position] = Id;
        }

        /**
         * @brief 在互斥保护下读取指定执行域的线程标识。
         * @param Slot 要读取的线程槽位。
         * @return 槽位当前保存的线程标识副本；尚未记录时为空标识。
         */
        [[nodiscard]] auto Get(const ThreadSlot Slot) const
            -> std::thread::id
        {
            const auto Position = static_cast<std::size_t>(Slot);
            std::lock_guard Lock{Mutex_};
            return Threads_[Position];
        }

    private:
        /** @brief 串行化线程标识的读写。 */
        mutable std::mutex Mutex_;

        /** @brief 按执行域槽位保存观察到的线程标识。 */
        std::array<std::thread::id, static_cast<std::size_t>(ThreadSlot::Count)> Threads_{};
    };

    /** @brief 统计 QUIC 服务端包处理及关闭生命周期事件。 */
    struct PacketProbe final
    {
        /**
         * @brief 创建绑定指定对端的生命周期探针。
         * @param KindValue 探针观察的对端。
         * @param EventsValue 接收 B 对端进展事件的共享通道。
         * @param ThreadsValue 接收数据包回调线程标识的共享观察器。
         */
        PacketProbe(const PeerKind KindValue, std::shared_ptr<SignalBus> EventsValue,
            std::shared_ptr<ThreadObservation> ThreadsValue)
            : Kind(KindValue), Events(std::move(EventsValue)), Threads(std::move(ThreadsValue))
        {
        }

        /**
         * @brief 根据服务端生命周期阶段累计探针结果。
         * @param Event 要处理的 QUIC 服务端生命周期事件。
         * @details 仅在收到或接纳包时发布 B 事件。
         */
        auto Handle(const Quic::ServerLifecycleEvent Event)
            -> void
        {
            if (Event.Stage == Quic::ServerLifecycleStage::PacketReceived)
            {
                Received.fetch_add(1U, std::memory_order_relaxed);
                auto Slot = ThreadSlot::BReceive;
                if (Kind == PeerKind::A)
                {
                    Slot = ThreadSlot::AReceive;
                }
                Threads->Record(Slot, std::this_thread::get_id());
                if (Kind == PeerKind::B)
                {
                    Signal(Events, HolEvent::BReceived);
                }
            }
            else if (Event.Stage == Quic::ServerLifecycleStage::PacketAccepted)
            {
                Accepted.fetch_add(1U, std::memory_order_relaxed);
                if (Kind == PeerKind::B)
                {
                    Signal(Events, HolEvent::BAccepted);
                }
            }
            else if (Event.Stage == Quic::ServerLifecycleStage::Closed)
            {
                CloseLifecycle.fetch_add(1U, std::memory_order_relaxed);
            }
        }

        /** @brief 本探针观察的对端。 */
        PeerKind Kind;

        /** @brief 用于报告 B 对端进展的事件通道。 */
        std::shared_ptr<SignalBus> Events;

        /** @brief 用于记录收包回调线程的共享观察器。 */
        std::shared_ptr<ThreadObservation> Threads;

        /** @brief 已收到的服务端数据包次数。 */
        std::atomic<std::uint64_t> Received{0};

        /** @brief 已接纳的服务端数据包次数。 */
        std::atomic<std::uint64_t> Accepted{0};

        /** @brief 已观察到的服务端关闭生命周期次数。 */
        std::atomic<std::uint64_t> CloseLifecycle{0};
    };
} // namespace
