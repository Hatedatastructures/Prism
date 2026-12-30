/**
 * @file WirePump.hpp
 * @brief HTTP/2 数据和控制帧的单协程写泵。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Http2::Detail
{
    namespace Net = boost::asio;

    /** @brief 共享持有的 HTTP/2 会话。 */
    using SharedH2Session = std::shared_ptr<Session>;

    /**
     * @brief 持有 HTTP/2 写入队列和底层数据面。
     * @details 写协程串行更新状态并优先冲刷控制帧。
     * @note 调用者须保持写泵存活，直到发起的异步操作结束。
     */
    class WirePump final : public std::enable_shared_from_this<WirePump>
    {
    public:
        /** @brief 等待事件写入或退休的结果。 */
        using WriteResult = std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 首次 wire 失败的一次性通知回调。
         * @param 1 首个 wire 失败。
         */
        using FailureCallback = std::function<void(Prism::Fault::Failure)>;
        /** @brief 交付单个事件完成结果的通道。 */
        using CompletionChannel =
            Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

        /** @brief 触发物理冲刷的批次字节阈值。 */
        static constexpr std::size_t FlushThreshold{96U * 1024U};
        /** @brief 每连接排队、批次、在途和会话待写字节的总预算。 */
        static constexpr std::size_t WireBudget{4U * 1024U * 1024U};
        /** @brief 为高优先级控制帧保留的 wire 字节。 */
        static constexpr std::size_t ControlReserve{128U * 1024U};
        /** @brief 为一帧最大 DATA 及其 9 字节帧头保留的空间。 */
        static constexpr std::size_t FrameReserve{64U * 1024U + 9U};
        /** @brief 当前事件加排队事件的数量上限。 */
        static constexpr std::size_t EventLimit{1024U};

        /**
         * @brief 绑定底层数据面、会话和失败回调。
         * @param Endpoint 按值共享持有的 wire 数据面。
         * @param Session 提供帧构建、窗口和 executor 的会话。
         * @param OnFailure 首次 wire 失败时调用一次的回调。
         */
        WirePump(std::shared_ptr<Prism::Transport::ByteStream> Endpoint, SharedH2Session Session,
            FailureCallback OnFailure);

        /**
         * @brief 禁止复制写泵。
         * @param 1 不可复制的源对象。
         */
        WirePump(const WirePump&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的源对象。
         * @return 此操作不可调用。
         */
        auto operator=(const WirePump&) -> WirePump& = delete;

        /**
         * @brief 复制并按序装配一段流数据。
         * @param StreamId 目标流标识。
         * @param Data 待复制数据，须保持有效且不变至协程完成。
         * @return 等待装配结束；返回已装配字节数及错误。
         * @details 成功不保证已物理写出。
         */
        [[nodiscard]] auto WriteData(std::int32_t StreamId, std::span<const std::byte> Data)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 前缀与正文按同一数据事件保序装配，可超过单事件副本预算。
         * @param StreamId 目标流标识。
         * @param Prefix 前缀；投递时复制到泵内，须保持有效且不变至协程完成。
         * @param Data 借用的正文；须保持有效且不变至协程完成，取消不提前解除借用。
         * @return 等待装配回执；返回已装配的前缀和正文字节数及错误，成功不保证物理写完。
         * @details 正文只按已装配部分计入 wire 预算。
         */
        [[nodiscard]] auto WriteDataParts(std::int32_t StreamId, std::span<const std::byte> Prefix,
            std::span<const std::byte> Data)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 按事件顺序提交结束流的头字段。
         * @param StreamId 目标流标识。
         * @param Headers 按值移交的头字段。
         * @return 等待写入底层；成功表示头字段已写出，失败返回错误。
         */
        [[nodiscard]] auto FinishHeaders(std::int32_t StreamId, HeaderList Headers)
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 写 END_STREAM 空 DATA 帧；按事件序排在已提交数据之后。
         * @param StreamId 目标流标识。
         * @return 等待写入底层；成功表示结束帧已写出，失败返回错误。
         */
        [[nodiscard]] auto Finish(std::int32_t StreamId)
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 在已提交数据后请求底层写半关闭。
         * @return 等待半关闭处理；成功表示底层半关闭完成，失败返回错误。
         * @details 接管后须由写泵驱动底层关闭。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 将会话中的控制帧移交给写泵。
         * @return 等待移交结果；成功不保证控制帧已写到底层，失败返回错误。
         * @details 此操作不等待底层写入。
         */
        [[nodiscard]] auto FlushControl()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 同步收集当前控制帧并唤醒写协程。
         * @return 成功表示控制帧已移交；失败返回原因。
         * @details 须在会话 executor 调用，不等待底层写。
         */
        [[nodiscard]] auto PostControl()
            -> WriteResult;

        /**
         * @brief 记录输入方向终态并唤醒空闲写协程。
         * @param Failure 输入终态；成功值按 EOF 处理。
         * @details 第一次通知生效；现有信用可继续使用。
         */
        auto NotifyInputClosed(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 标记未完成写入为取消并唤醒写泵，不直接取消底层在途写。
         * @return 存在待处理写入且已标记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CancelPending() noexcept
            -> bool;

        /** @brief 封止新写入并唤醒写协程；尚未装配的数据事件可能以连接中止结束。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询记录的首个 wire 失败。
         * @return 已记录的首个失败；无失败时返回成功值。
         */
        [[nodiscard]] auto CloseFailure() const noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 查询写协程是否已真实退栈。
         * @return 写协程已完成退休回调时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 封止新写入并等待写协程退出。
         * @return 等待退休；无失败时成功，否则返回记录的首个错误。
         * @details 取消不会提前解除退休等待。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 获取供读路径借用的已选定数据面。
         * @return 数据面指针；未设置时为空，使用期间须保持写泵存活。
         */
        [[nodiscard]] auto Plane() noexcept
            -> Prism::Transport::ByteStream*;

    private:
        /** @brief 写泵处理的事件类别。 */
        enum class EventKind : std::uint8_t
        {
            /** @brief 装配一段 DATA 载荷。 */
            Data,
            /** @brief 提交结束流的头字段。 */
            Headers,
            /** @brief 写空的 END_STREAM DATA 帧。 */
            EndStream,
            /** @brief 冲刷已提交数据后半关闭底层写入端。 */
            Shutdown,
        };

        /**
         * @brief 保存写泵中排队的流事件及其完成状态。
         * @note 发起借用写入的协程完成前，正文须保持有效且不变。
         */
        struct Event final
        {
            /** @brief 本事件的处理类别。 */
            EventKind Kind{EventKind::Data};
            /** @brief 目标 HTTP/2 流 ID。 */
            std::int32_t StreamId{0};
            /** @brief 泵内持有的 DATA 正文或前缀副本。 */
            std::vector<std::byte> Payload;
            /** @brief 调用方借用的 DATA 正文。 */
            std::span<const std::byte> Borrowed;
            /** @brief 按值移交的结束头字段。 */
            HeaderList Headers;
            /** @brief 已装配的数据字节数。 */
            std::size_t Offset{0};
            /** @brief 本事件占用的 wire 预算字节数。 */
            std::size_t Reservation{0};
            /** @brief 向等待者交付事件结果的通道。 */
            std::shared_ptr<CompletionChannel> Done;
        };

        /**
         * @brief 记录首个 wire 失败并一次性通知关闭链。
         * @param Failure 要记录的失败。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 校验预算后排入事件。
         * @param Value 要移交所有权的事件。
         * @return 成功表示事件已入队；失败返回原因。
         * @details 需要时启动写协程。
         */
        [[nodiscard]] auto PostEvent(std::shared_ptr<Event> Value)
            -> WriteResult;

        /** @brief 幂等启动由共享 owner 保活的写协程。 */
        auto StartWriter() noexcept
            -> void;

        /**
         * @brief 发布写协程退休状态。
         * @param Error 写协程未捕获异常；空表示正常退出。
         */
        auto RetireWriter(std::exception_ptr Error) noexcept
            -> void;

        /**
         * @brief 检查全部待写字节加额外值是否在预算内。
         * @param Additional 本次拟增加的字节数。
         * @param Limit 本次检查使用的总字节上限。
         * @return 合计未超限时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WithinBudget(std::size_t Additional, std::size_t Limit) const noexcept
            -> bool;

        /**
         * @brief 失败当前及全部排队事件。
         * @param Failure 交付给等待者的失败；已有失败优先。
         */
        auto FailOutstanding(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录资源超限并返回首个失败。
         * @return 已记录的首个失败。
         */
        [[nodiscard]] auto RejectOverBudget() noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 按事件队列顺序装配、冲刷并等待关闭。
         * @return 等待写协程退出；退出原因由退休状态和首败字段记录。
         */
        [[nodiscard]] auto RunWriter()
            -> Net::awaitable<void>;

        /**
         * @brief 处理当前事件。
         * @return 等待当前事件处理；DATA 成功可能早于物理写出，失败时返回原因。
         */
        [[nodiscard]] auto RunEvent()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 装配当前 DATA 事件。
         * @return 等待 DATA 装配结束；成功表示所有权已移交，失败时返回原因。
         */
        [[nodiscard]] auto RunDataEvent()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 收集控制帧后提交当前结束头字段。
         * @return 等待头字段写出结束；失败时返回原因。
         */
        [[nodiscard]] auto RunHeadersEvent()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 依次冲刷控制批次和 DATA 批次。
         * @return 等待全部已交换字节写出；失败时返回原因。
         * @details 控制帧优先。
         */
        [[nodiscard]] auto FlushBatch()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 在等待 DATA 信用前优先冲刷控制帧批次。
         * @return 等待控制帧写入结束；成功表示批次已写完，失败返回错误。
         */
        [[nodiscard]] auto FlushControlBatch()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 装配当前 DATA 事件的下一帧。
         * @param[in,out] Current 正在装配的数据事件。
         * @return 等待装配或唤醒；true 表示继续或重试，false 表示发生失败或关闭。
         */
        [[nodiscard]] auto AssembleDataFrame(Event& Current)
            -> Net::awaitable<bool>;

        /** @brief 冲刷 Inflight_ 缓冲中的全部 wire 字节，优先使用有界同步写入。 */
        [[nodiscard]] auto FlushInflight()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 从空闲池取出或新建事件对象及其完成通道。
         * @param Kind 待初始化的事件类别。
         * @param CallerExecutor 等待完成回执的调用方执行器。
         * @return 就绪的共享事件对象。
         */
        [[nodiscard]] auto AcquireEvent(EventKind Kind, const Net::any_io_executor& CallerExecutor)
            -> std::shared_ptr<Event>;

        /**
         * @brief 在正常收齐完成回执后回收独占事件以供复用。
         * @param Item 待归还的共享事件对象。
         */
        auto RecycleEvent(std::shared_ptr<Event> Item) noexcept
            -> void;

        /**
         * @brief 冲刷一块 wire 字节到已选定端点。
         * @param Chunk 只借用至等待返回的 wire 字节。
         * @return 等待后交付实际写入字节数及失败状态。
         */
        [[nodiscard]] auto WriteWire(std::span<const std::byte> Chunk)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 完成当前事件并释放其预算。
         * @param[in,out] Current 要完成的当前事件。
         * @param Failure 交付给等待者的终态。
         */
        auto CompleteEvent(std::shared_ptr<Event>& Current, Prism::Fault::Failure Failure) noexcept
            -> void;

        /** @brief 接管后的唯一 wire 数据面。 */
        std::shared_ptr<Prism::Transport::ByteStream> Endpoint_;
        /** @brief 提供帧构建和窗口状态的会话。 */
        SharedH2Session Session_;
        /** @brief 首次 wire 失败时消费的一次性回调。 */
        FailureCallback OnFailure_;
        /** @brief 等待装配的事件队列。 */
        std::deque<std::shared_ptr<Event>> Events_;
        /** @brief 当前正在处理的事件。 */
        std::shared_ptr<Event> Current_;
        /** @brief 队列和当前事件保留的预算字节数。 */
        std::size_t EventBytes_{0};
        /** @brief 上次让出执行器后已连续装配的 DATA 字节数（每 256 KiB 让出一次）。 */
        std::size_t YieldBytes_{0};
        /** @brief 等待物理写出的 DATA 帧批次。 */
        std::vector<std::byte> Batch_;
        /** @brief 优先于 DATA 写出的控制帧批次。 */
        std::vector<std::byte> ControlBatch_;
        /** @brief 正在底层写出的 wire 字节。 */
        std::vector<std::byte> Inflight_;
        /** @brief 已完成并可复用的事件对象池，消除热路径事件与通道分配。 */
        std::vector<std::shared_ptr<Event>> FreeEvents_;
        /** @brief 唤醒写协程的事件通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Wake_;
        /** @brief 在写协程退休时关闭的 drain 屏障。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Idle_;
        /** @brief 是否已封止新事件。 */
        bool Closed_{false};
        /** @brief 是否已收到输入方向终态。 */
        bool InputClosed_{false};
        /** @brief 输入方向的首个终态。 */
        Prism::Fault::Failure InputFailure_{};
        /** @brief 是否已启动写协程。 */
        bool WriterStarted_{false};
        /** @brief 写协程是否已真实退栈。 */
        std::atomic_bool Retired_{false};
        /** @brief 是否已调用首败通知回调。 */
        bool FailureNotified_{false};
        /** @brief 粘滞保留的首个 wire 失败。 */
        Prism::Fault::Failure FirstFailure_{};
    };

} // namespace Prism::Http2::Detail
