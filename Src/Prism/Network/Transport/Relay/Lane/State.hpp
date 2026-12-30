/**
 * @file State.hpp
 * @brief 双向字节流中继状态、泵输入与空闲计时辅助声明。
 */
#pragma once

#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    /**
     * @brief 将中继异常转换为领域失败。
     * @param Error 待转换的异常；空异常指针表示无失败。
     * @return 内存、原生系统或其他异常对应的失败；无异常时返回成功。
     */
    [[nodiscard]] auto FailureFromException(std::exception_ptr Error) noexcept
        -> Prism::Fault::Failure;

    /** @brief 保存双向中继的资源、进度和完成状态。 */
    class LaneState final : public std::enable_shared_from_this<LaneState>
    {
    public:
        /**
         * @brief 接管两条中继流和生命周期状态。
         * @param Input 按值移交的中继资源和观察配置；缓冲池须保持有效。
         * @param Executor 中继 worker 使用的执行器。
         */
        LaneState(RelayLaneInput Input, Net::any_io_executor Executor);

        /**
         * @brief 记录指定方向的首个失败并更新整体失败。
         * @param Direction 方向下标，须为 0 或 1。
         * @param Failure 待记录的结果；成功值被忽略。
         */
        auto Record(std::size_t Direction, Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录整体失败；已有取消原因可被后续失败替换。
         * @param Failure 待记录的结果；成功值被忽略。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录方向失败并请求取消中继生命周期。
         * @param Direction 方向下标，须为 0 或 1。
         * @param Failure 待记录的失败。
         */
        auto Fail(std::size_t Direction, Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录写入进度，并按需要通知首字节和刷新流量。
         * @param Direction 方向下标，须为 0 或 1。
         * @param Bytes 本次写入的字节数。
         */
        auto RecordWrite(std::size_t Direction, std::size_t Bytes) noexcept
            -> void;

        /**
         * @brief 累计一个方向读取的字节数。
         * @param Direction 方向下标，须为 0 或 1。
         * @param Bytes 本次读取的字节数。
         */
        auto RecordRead(std::size_t Direction, std::size_t Bytes) noexcept
            -> void;

        /**
         * @brief 是否需要在工作线程上检查超时或提交字节进度。
         * @return 启用空闲超时或流量观察时返回 true，否则返回 false。
         */
        [[nodiscard]] auto NeedsTick() const noexcept
            -> bool;

        /**
         * @brief 是否允许共享工作线程时钟。
         * @return 未启用超时或超时不小于 1000 毫秒时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanShareTick() const noexcept
            -> bool;

        /**
         * @brief 双向写入与定时器在同一执行域，按时钟合并增量。
         * @param Now 当前单调时刻。
         * @return 已达到空闲期限时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnTick(std::chrono::steady_clock::time_point Now) noexcept
            -> bool;

        /**
         * @brief 将指定方向累积的流量交给观察器。
         * @param Direction 方向下标，须为 0 或 1。
         */
        auto FlushTraffic(std::size_t Direction) noexcept
            -> void;

        /** @brief 释放本状态持有的两条流。 */
        auto CloseStreams() noexcept
            -> void;

        /** @brief 归还尚未移交给方向泵的初始缓冲。 */
        auto ReleaseUnusedBuffers() noexcept
            -> void;

        /** @brief 空 EOF 后归还未领用的预约，反向泵再启动时仅申请自己的缓冲。 */
        auto EndEmptyTcpDirection() noexcept
            -> void;

        /**
         * @brief 在内置存储中接管一次完成处理器。
         * @tparam Handler 完成处理器类型，须满足内置存储的大小和移动约束。
         * @param HandlerValue 按值移交的处理器。
         */
        template <class Handler>
        auto InstallCompletion(Handler HandlerValue) noexcept
            -> void
        {
            using Value = std::decay_t<Handler>;
            static_assert(
                sizeof(Value) <= CompletionCapacity && alignof(Value) <= alignof(std::max_align_t));
            static_assert(std::is_nothrow_move_constructible_v<Value>);
            std::construct_at(reinterpret_cast<Value*>(CompletionStorage_), std::move(HandlerValue));
            Completion_ = [](void* Storage)
            {
                auto* Held = std::launder(reinterpret_cast<Value*>(Storage));
                Value Completion(std::move(*Held));
                std::destroy_at(Held);
                std::move(Completion)();
            };
        }

        /**
         * @brief 标记方向泵的协程帧已进入。
         * @param Direction 方向下标，须为 0 或 1。
         */
        auto FrameStarted(std::size_t Direction) noexcept
            -> void;

        /**
         * @brief 标记方向泵的协程帧已返回，并尝试交付完成。
         * @param Direction 方向下标，须为 0 或 1。
         */
        auto FrameReturned(std::size_t Direction) noexcept
            -> void;

        /**
         * @brief 标记方向泵的完成处理器尚未调用或返回。
         * @param Direction 方向下标，须为 0 或 1。
         */
        auto HandlerStarted(std::size_t Direction) noexcept
            -> void;

        /**
         * @brief 登记处理器是否调用并已返回，必要时记录失败。
         * @param Direction 方向下标，须为 0 或 1。
         * @param Invoked 处理器是否实际执行。
         */
        auto HandlerReturned(std::size_t Direction, bool Invoked) noexcept
            -> void;

        /** @brief 标记两方向启动阶段结束，检查未调用处理器并尝试完成。 */
        auto LaunchFinished() noexcept
            -> void;

        /** @brief 接管的两个方向对应的流。 */
        std::array<std::unique_ptr<ByteStream>, 2> Streams;
        /** @brief 借用的缓冲池，须保持至中继完成。 */
        BufferPool& Buffers;
        /** @brief 方向泵申请缓冲时使用的字节数。 */
        std::size_t BufferSize;
        /** @brief 中继使用的流量观察配置。 */
        Prism::Foundation::TrafficObservation Observation;
        /** @brief 可选的首个非零写入通知。 */
        std::function<void(std::size_t)> FirstTransfer;
        /** @brief 空闲超时期限；非正值时不更新空闲计时。 */
        std::chrono::milliseconds IdleTimeout;
        /** @brief 中继完成处理使用的 worker 执行器。 */
        Net::any_io_executor Worker;
        /** @brief 创建状态时的线程标识，用于完成投递失败时判断能否直接调用。 */
        std::thread::id WorkerThread;
        /** @brief 中继共享的取消和活动生命周期。 */
        std::shared_ptr<ConnLifetime> Lifetime;
        /** @brief 尚未交给方向泵的双向活动预约。 */
        std::optional<ConnLifetime::Directions> Directions;
        /** @brief 累计的方向结果和整体失败。 */
        RelayLaneResult Output;
        /** @brief 两个方向各自累计读取的字节数。 */
        std::array<std::size_t, 2> ReadTotal{};
        /** @brief 启用空闲检测时使用的定时器。 */
        std::optional<Net::steady_timer> Idle;
        /** @brief 是否注册在线程共享粗粒度空闲超时轮上。 */
        bool UsesCoarseIdleWheel{false};
        /** @brief 最近一次非零写入的时间。 */
        std::chrono::steady_clock::time_point LastActivity{};
        /** @brief 当前空闲周期内是否观察到非零写入，避免每次写调用 steady_clock::now()。 */
        bool ActivitySeen{false};
        /** @brief 两个方向是否已报告首个非零写入。 */
        std::array<bool, 2> FirstTransferReported{};
        /** @brief 两个方向尚未提交观察器的流量字节数。 */
        std::array<std::size_t, 2> PendingTraffic{};
        /** @brief 尚未移交给方向泵的初始缓冲预约。 */
        std::array<std::optional<BufferLease>, 2> InitialBuffers;
        /** @brief 已有方向以空 EOF 退出，后续不再为它预约初始缓冲。 */
        bool SingleTcpDirection_{false};
        /** @brief 调用方是否请求取消。 */
        bool CallerCanceled{false};
        /** @brief 空闲定时器是否已停止。 */
        bool IdleStopped{false};

    private:
        /** @brief 触发流量观察提交的累计字节阈值。 */
        static constexpr std::size_t TrafficBatchSize = 8U * 1024U * 1024U;
        /** @brief 内置完成处理器存储的字节容量。 */
        static constexpr std::size_t CompletionCapacity = 128;

        /** @brief 记录单方向泵的协程帧和处理器返回状态。 */
        struct PumpStatus final
        {
            /** @brief 方向泵的协程帧是否已返回。 */
            bool FrameReturned{true};
            /** @brief 方向泵的完成处理器是否已返回。 */
            bool HandlerReturned{true};
            /** @brief 方向泵的完成处理器是否实际执行。 */
            bool HandlerInvoked{true};
        };

        /**
         * @brief 检查两个方向的帧和处理器是否均已返回。
         * @return 全部返回时为 true，否则为 false。
         */
        [[nodiscard]] auto PumpsReturned() const noexcept
            -> bool;

        /**
         * @brief 启动阶段结束且两方向退出后尝试交付完成处理器。
         * @param AllowInline 在工作线程启动完成后是否允许 dispatch 内联完成。
         */
        auto QueueCompletion(bool AllowInline) noexcept
            -> void;

        /** @brief 两个方向的帧与处理器返回状态。 */
        std::array<PumpStatus, 2> Pumps_{};
        /** @brief 按最大对齐要求预留的完成处理器存储。 */
        alignas(std::max_align_t) std::byte CompletionStorage_[CompletionCapacity];
        /** @brief 调用并销毁内置完成处理器的函数。 */
        void (*Completion_)(void*){nullptr};
        /** @brief 两个方向的启动流程是否仍在进行。 */
        bool Launching_{true};
        /** @brief 完成处理器是否已安排交付。 */
        bool CompletionPosted_{false};
    };

    /** @brief 登记泵协程帧并在析构时记录其返回。 */
    class FrameReceipt final
    {
    public:
        /**
         * @brief 登记一个方向的泵协程帧。
         * @param Owner 借用的中继状态，须活到回执销毁。
         * @param Direction 方向下标，须为 0 或 1。
         */
        FrameReceipt(LaneState& Owner, std::size_t Direction) noexcept;

        /**
         * @brief 禁止复制帧回执。
         * @param 1 不可复制的源回执。
         */
        FrameReceipt(const FrameReceipt&) = delete;

        /**
         * @brief 禁止复制赋值帧回执。
         * @param 1 不可复制的源回执。
         * @return 此操作不可调用。
         */
        auto operator=(const FrameReceipt&) -> FrameReceipt& = delete;

        /**
         * @brief 移交帧返回登记责任。
         * @param Other 被移动的源回执。
         */
        FrameReceipt(FrameReceipt&& Other) noexcept;

        /** @brief 持有登记责任时标记对应方向的帧已返回。 */
        ~FrameReceipt();

    private:
        /** @brief 借用的中继状态；移交后为空。 */
        LaneState* Owner_;
        /** @brief 对应的方向下标。 */
        std::size_t Direction_;
    };

    /** @brief 保存单方向泵所需的状态、预约和缓冲。 */
    struct PumpInput final
    {
        /** @brief 方向泵运行期间持有的中继状态。 */
        std::shared_ptr<LaneState> Owner;
        /** @brief 本次泵处理的方向下标。 */
        std::size_t Direction;
        /** @brief 在泵帧返回时登记完成的回执。 */
        FrameReceipt Receipt;
        /** @brief 本方向持有的生命周期预约。 */
        ConnLifetime::IoGuard Guard;
        /** @brief 非 TCP 直通路径可用的缓冲租约。 */
        std::optional<BufferLease> Buffer;
    };

    /** @brief 持有双向泵启动所需的预约和缓冲。 */
    struct PumpResources final
    {
        /** @brief 第一个方向的生命周期预约。 */
        ConnLifetime::IoGuard FirstGuard;
        /** @brief 第二个方向的生命周期预约。 */
        ConnLifetime::IoGuard SecondGuard;
        /** @brief 第一个方向可选的缓冲租约。 */
        std::optional<BufferLease> FirstBuffer;
        /** @brief 第二个方向可选的缓冲租约。 */
        std::optional<BufferLease> SecondBuffer;
    };

    /**
     * @brief 从缓冲池取得两个方向的缓冲租约。
     * @param Pool 借用的缓冲池。
     * @param Size 两个缓冲使用的大小类别。
     * @return 成功时返回两个租约；任一申请失败时返回错误。
     */
    [[nodiscard]] auto AcquireBuffers(BufferPool& Pool, BufferPool::SizeClass Size) noexcept
        -> std::expected<std::array<BufferLease, 2>, Prism::Fault::Failure>;

    /**
     * @brief 复用本方向预约或申请初始缓冲，整块资源不足时回退到分片。
     * @param Input 借用方向及持有预约的中继状态。
     * @return 本方向已有租约或预约成功时返回成功，否则返回申请错误。
     */
    [[nodiscard]] auto PrepareInitialTcpBuffers(const PumpInput& Input) noexcept
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 为中继状态启动粗粒度空闲轮或独立空闲定时器。
     * @param Owner 需要空闲超时或进度刷新的中继状态。
     */
    auto StartIdleTracking(const std::shared_ptr<LaneState>& Owner)
        -> void;

    /**
     * @brief 停止空闲计时并记录取消计时器时的异常。
     * @param Owner 持有空闲计时器的中继状态。
     */
    auto StopIdle(LaneState& Owner) noexcept
        -> void;

    /**
     * @brief 执行一个方向的通用字节流中继泵。
     * @param Input 按值持有的方向状态、预约和缓冲。
     * @return 等待本方向泵退出；失败记录在中继状态。
     */
    [[nodiscard]] auto RunGenericPump(PumpInput Input)
        -> Net::awaitable<void>;

    /**
     * @brief 执行一个方向的 TCP 批量中继泵。
     * @param Input 按值持有的方向状态和预约。
     * @return 等待本方向泵退出；失败记录在中继状态。
     */
    [[nodiscard]] auto RunTcpPump(PumpInput Input)
        -> Net::awaitable<void>;
} // namespace Prism::Transport::Detail
