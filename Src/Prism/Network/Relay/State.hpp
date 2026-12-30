/**
 * @file State.hpp
 * @brief 双向中继共享状态与内部工作函数声明。
 */
#pragma once

#include <Prism/Network/Relay.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Network::Relay::Detail
{
    /**
     * @brief 将当前活跃异常映射为中继失败值。
     * @return 内存、系统或通用 I/O 对应的失败值。
     */
    [[nodiscard]] auto CurrentFailure() noexcept
        -> Fault::Failure;

    /**
     * @brief 为转发方向构造首次传输通知函数。
     * @param Observer 可选的共享观察者。
     * @return 持有观察者的通知函数；观察者为空时返回空函数。
     */
    [[nodiscard]] auto MakeFirstTransferHandler(
        const std::shared_ptr<Prism::Contract::Services::FirstTransfer>& Observer)
        -> std::function<void(std::size_t)>;

    /**
     * @brief 为中继工作创建串行执行域。
     * @param Executor 底层基础执行器。
     * @return 用于串行驱动中继状态的 strand 执行器。
     */
    [[nodiscard]] auto MakeRelayExecutor(const Net::any_io_executor& Executor)
        -> Net::any_io_executor;

    /** @brief 持有中继请求、执行域、缓冲及双向转发状态。 */
    class RelayState final
    {
    public:
        /** @brief 通用读取方向初始缓冲字节数。 */
        static constexpr std::size_t InitialBufferSize{64U * 1024U};
        /** @brief 直通读取方向初始缓冲字节数。 */
        static constexpr std::size_t DirectInitialBufferSize{64U * 1024U};
        /** @brief 内存承压时的降档缓冲字节数。 */
        static constexpr std::size_t PressureBufferSize{16U * 1024U};
        /** @brief 进入内存压力状态的高水位字节数。 */
        static constexpr std::size_t PressureHighWater{20U * 1024U * 1024U};
        /** @brief 解除内存压力状态的低水位字节数。 */
        static constexpr std::size_t PressureLowWater{16U * 1024U * 1024U};
        /** @brief 连续同步操作让出调度前的批次上限。 */
        static constexpr std::size_t ImmediateBatchSize{64U};
        /** @brief 触发流量统计刷入的累计字节阈值。 */
        static constexpr std::uint64_t TrafficBatchSize{8U * 1024U * 1024U};
        /** @brief 读等待期间允许释放缓冲的空闲时长。 */
        static constexpr auto BufferIdleTime{std::chrono::seconds(2)};

        /**
         * @brief 接管中继请求并绑定中继执行域和空闲计时器。
         * @param Value 按引用移出所有权的中继请求。
         * @param Raw 出站是否为未装饰的原生 TCP 套接字。
         * @param Domain 驱动中继状态的执行器。
         */
        explicit RelayState(Request& Value, bool Raw, Net::any_io_executor Domain);

        /**
         * @brief 按单次读取量与共享池压力自适应调整方向缓冲大小。
         * @param Direction 方向下标，0 为上行、1 为下行。
         * @param Transferred 本次读取得到的字节数。
         */
        auto AdaptBuffer(std::size_t Direction, std::size_t Transferred) noexcept
            -> void;

        /**
         * @brief 记录指定方向的首个失败并刷新对应待提交流量。
         * @param Direction 方向下标。
         * @param Failure 待记录的结果；成功值不覆盖已有故障。
         */
        auto Record(std::size_t Direction, Fault::Failure Failure) noexcept
            -> void;

        /** @brief 刷新待提交流量并幂等取消、关闭两端载体与空闲计时器。 */
        auto Close() noexcept
            -> void;

        /** @brief 标记单方向泵完成；两方向均退出后取消空闲计时器。 */
        auto FinishPump()
            -> void;

        /**
         * @brief 处理直通读取等待的结果并在空闲时归还缓冲。
         * @param Direction 方向下标。
         * @param Ready 等待可读返回的错误或空闲标志。
         * @return 可继续当前读取循环时返回 true，失败或已关闭时返回 false。
         */
        [[nodiscard]] auto AcceptReadiness(std::size_t Direction, const Transport::RelayWaitResult& Ready)
            -> bool;

        /**
         * @brief 尝试在直通会话上执行非阻塞读取。
         * @param Direction 方向下标。
         * @param Buffer 接收读取字节的可写缓冲。
         * @param Cancelled 当前协程是否已收到取消请求。
         * @return 有即时结果或已取消时返回结果；需异步等待时为空。
         */
        [[nodiscard]] auto TryRead(std::size_t Direction, std::span<std::byte> Buffer, bool Cancelled)
            -> std::optional<IoResult>;

        /**
         * @brief 尝试在直通会话上执行非阻塞写入。
         * @param Direction 方向下标。
         * @param Buffer 待写出的只读缓冲。
         * @param Cancelled 当前协程是否已收到取消请求。
         * @return 有即时结果或已取消时返回结果；需异步等待时为空。
         */
        [[nodiscard]] auto TryWrite(std::size_t Direction, std::span<const std::byte> Buffer, bool Cancelled)
            -> std::optional<IoResult>;

        /**
         * @brief 尝试在直通会话上同步半关闭写方向。
         * @param Direction 目标方向下标。
         * @param Cancelled 当前协程是否已收到取消请求。
         * @return 已同步处理或取消时返回结果；无直通会话时为空。
         */
        [[nodiscard]] auto TryShutdown(std::size_t Direction, bool Cancelled)
            -> std::optional<Prism::IoTransport::ControlResult>;

        /**
         * @brief 计算读取等待使用的缓冲空闲期限。
         * @param Direction 读取方向。
         * @return 缓冲为空时返回零，否则返回预设空闲时长。
         */
        [[nodiscard]] auto ReadIdleAfter(std::size_t Direction) const noexcept
            -> std::chrono::milliseconds;

        /**
         * @brief 保证当前读取方向有缓冲；获取失败由同一个 relay owner 关闭载体。
         * @param Direction 方向下标。
         * @return 缓冲就绪时返回 true，申请失败时返回 false。
         */
        [[nodiscard]] auto PrepareReadBuffer(std::size_t Direction)
            -> bool;

        /**
         * @brief EOF 半关闭由泵处理；其余读终态统一保留首因并关闭。
         * @param Direction 方向下标。
         * @param Part 本次读取结果。
         * @return 读取正常且非空时返回 true，否则记录失败并关闭返回 false。
         */
        [[nodiscard]] auto ContinueAfterRead(std::size_t Direction, IoResult Part)
            -> bool;

        /**
         * @brief 校验单次读取字节数不超过缓冲容量。
         * @param Direction 方向下标。
         * @param Part 本次读取结果。
         * @param Capacity 当前读取缓冲的容量上限。
         * @return 未越界时返回 true，越界时记录错误并关闭返回 false。
         */
        [[nodiscard]] auto AcceptRead(std::size_t Direction, IoResult Part, std::size_t Capacity)
            -> bool;

        /**
         * @brief 是否需要监视空闲或提交尚未到达批量阈值的字节。
         * @return 启用空闲超时或流量观察时返回 true，否则返回 false。
         */
        [[nodiscard]] auto NeedsTick() const noexcept
            -> bool;

        /**
         * @brief 复用现有定时器，空闲检查优先于统计刷新。
         * @return 下一个工作域唤醒时间。
         */
        [[nodiscard]] auto NextTick() const noexcept
            -> std::chrono::steady_clock::time_point;

        /** @brief 在启用空闲超时时标记观测到活跃写入。 */
        auto Touch() noexcept
            -> void;

        /** @brief 初始化空闲超时的基准活动时刻。 */
        auto InitIdleClock() noexcept
            -> void;

        /**
         * @brief 借用已包装的共享出站传输载体。
         * @return 出站载体引用，有效期不超过本状态。
         */
        [[nodiscard]] auto Outbound() const
            -> const SharedIoTransport&;

        /**
         * @brief 借用指定方向的读取源载体；调用者须保持 RelayState owner 存活。
         * @param Direction 方向下标，0 为入站、1 为出站。
         * @return 源载体引用。
         */
        [[nodiscard]] auto Source(std::size_t Direction) const
            -> const SharedIoTransport&;

        /**
         * @brief 借用指定方向的写入目标载体；调用者须保持 RelayState owner 存活。
         * @param Direction 方向下标，0 为出站、1 为入站。
         * @return 目标载体引用。
         */
        [[nodiscard]] auto Destination(std::size_t Direction) const
            -> const SharedIoTransport&;

        /**
         * @brief 在方向首次产生非零写出时触发观察回调。
         * @param Direction 方向下标。
         */
        auto ReportFirstTransfer(std::size_t Direction) noexcept
            -> void;

        /**
         * @brief 将指定方向累积的字节增量刷入流量观察器。
         * @param Direction 方向下标。
         */
        auto FlushTraffic(std::size_t Direction) noexcept
            -> void;

        /**
         * @brief 校验并累计一次写入进度，失败或零写入时关闭两端。
         * @param Direction 方向下标。
         * @param Remaining 本次提交窗口的字节上限。
         * @param Part 本次写入返回的字节数和错误。
         * @return 写入成功且有进度时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CommitWrite(std::size_t Direction, std::size_t Remaining, IoResult Part)
            -> bool;

        /** @brief 驱动中继状态机的串行执行器。 */
        const Net::any_io_executor Executor;
        /** @brief 空闲超时与统计进度刷新的复用计时器。 */
        Net::steady_timer Idle;
        /** @brief 接管的中继请求配置与两端载体。 */
        Request Input;
        /** @brief 出站是否为未装饰的原生套接字。 */
        bool RawOutbound{false};
        /** @brief 两方向动态调整的读写缓冲租约。 */
        std::array<Memory::OwnedBytes, 2> Buffers;
        /** @brief 两方向预约到的直通中继会话。 */
        std::array<std::unique_ptr<Transport::RelaySession>, 2> Direct;
        /** @brief 两方向借用的同执行域快速字节流。 */
        std::array<std::unique_ptr<Transport::ByteStream>, 2> Fast;
        /** @brief 两方向移交前接管的会话退休所有者。 */
        std::array<std::shared_ptr<Transport::RelaySessionRetirement>, 2> Retirement;
        /** @brief 两方向连续满读次数计数。 */
        std::array<std::size_t, 2> FullReads{};
        /** @brief 两方向连续小读次数计数。 */
        std::array<std::size_t, 2> SmallReads{};
        /** @brief 两方向是否尝试非阻塞直通读取。 */
        std::array<bool, 2> TryImmediateRead{};
        /** @brief 两方向在下次空闲等待时是否收缩缓冲。 */
        std::array<bool, 2> TrimOnIdle{};
        /** @brief 稳态自适应采样计数器。 */
        std::array<std::uint32_t, 2> AdaptProbeCounter{};
        /** @brief 最近确认活跃的单调时刻。 */
        std::chrono::steady_clock::time_point LastActivity{};
        /** @brief 本周期内是否记录过成功写入。 */
        bool ActivitySeen{false};
        /** @brief 中继累计字节与故障结果。 */
        Result Output;
        /** @brief 已退出的方向泵计数。 */
        std::size_t Completed{0};
        /** @brief 是否已触发中继关闭。 */
        bool Closed{false};
        /** @brief 当前共享字节池是否处于高压滞回状态。 */
        bool MemoryConstrained{false};
        /** @brief 两方向是否已报告首次传输。 */
        std::array<bool, 2> FirstTransferReported{};
        /** @brief 两方向待批量提交的流量字节数。 */
        std::array<std::size_t, 2> PendingTraffic{0, 0};

    private:
        /**
         * @brief 按共享池的预约块观察值限制缓冲，并用滞回避免边界抖动。
         * @return 当前允许的最大单向缓冲字节数。
         */
        [[nodiscard]] auto BufferLimit() noexcept
            -> std::size_t;

        /**
         * @brief 取消并关闭单侧载体，捕获并记录首因。
         * @param Carrier 待关闭的载体。
         * @param Direction 载体对应的方向下标。
         */
        auto CloseCarrier(const SharedIoTransport& Carrier, std::size_t Direction) noexcept
            -> void;
    };

    /**
     * @brief 关闭并排空未能进入转发阶段的中继请求载体。
     * @param Input 按值接管的中继请求。
     * @param Failure 返回结果中保留的首个失败原因。
     * @return 等待两端关闭与活动排空后的中继结果。
     */
    [[nodiscard]] auto Reject(Request Input, Fault::Failure Failure)
        -> Net::awaitable<Result>;

    /**
     * @brief 完成字节流中继后的直通会话退休与原载体活动排空。
     * @param Owner 按值持有的中继状态。
     * @return 等待退休和排空尝试完成。
     */
    [[nodiscard]] auto FinishByteRelay(std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<void>;

    /**
     * @brief 在两端均支持直通会话时通过 RelayLane 执行独占字节流转发。
     * @param Owner 按值持有的中继状态。
     * @return 等待执行结束；已处理返回 true，回退通用双泵时返回 false。
     */
    [[nodiscard]] auto RunByteRelay(std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<bool>;

    /**
     * @brief 在中继执行域尝试直通中继或运行通用双泵及最终排空。
     * @param Owner 按值持有的中继状态。
     * @return 等待转发及两端排空结束后返回中继结果。
     */
    [[nodiscard]] auto RunOnExecutor(std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<Result>;
} // namespace Prism::Network::Relay::Detail
