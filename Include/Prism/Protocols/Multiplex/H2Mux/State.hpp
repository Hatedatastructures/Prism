/**
 * @file State.hpp
 * @brief H2Mux HTTP/2 会话的并发准入、共享传输及流退休 owner。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Mux::H2Mux
{
    /** @brief H2Mux 接入的 HTTP/2 子流。 */
    class Http2Stream;

    /**
     * @brief 持有 H2Mux 连接、入向流和关闭状态。
     * @note 除 Flush 外，调用方须保持对象存活至成员协程结束。
     * @note 连接状态和帧读写由 Strand 执行域协调。
     */
    struct H2State final : std::enable_shared_from_this<H2State>
    {
        /** @brief 串行执行域内传递刷新通知或写门令牌的通道。 */
        using FlushChannel = Net::experimental::channel<void(boost::system::error_code)>;
        /** @brief 传递根会话排空门令牌的并发通道。 */
        using DrainChannel = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        /** @brief 通知子流终态或排空进展的并发通道。 */
        using StreamDrainChannel = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        /** @brief 根连接和刷新使用的失败值。 */
        using Failure = Prism::Fault::Failure;

        /** @brief 记录一次刷新结果及关闭取消状态。 */
        struct FlushResult final
        {
            /** @brief 本次刷新记录的错误；成功时为空失败值。 */
            Failure Error;
            /** @brief 刷新失败是否被归因为关闭引发的取消。 */
            bool CloseCanceled{false};

            /**
             * @brief 检查刷新是否成功。
             * @return 错误值表示成功时返回 true，否则返回 false。
             */
            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Error.Succeeded();
            }

            /**
             * @brief 检查刷新是否失败。
             * @return 错误值表示失败时返回 true，否则返回 false。
             */
            [[nodiscard]] auto operator!() const noexcept
                -> bool
            {
                return Error.Failed();
            }
        };

        /** @brief 同一写门闩等待批次的实际写入结果，由 strand 串行访问。 */
        struct FlushBatch final
        {
            /**
             * @brief 创建单槽刷新结果通知通道。
             * @param Executor 等待批次结果的执行器。
             */
            explicit FlushBatch(Net::any_io_executor Executor) : Notify(std::move(Executor), 1)
            {
            }

            /** @brief 批次完成时取消以唤醒等待者的通知通道。 */
            FlushChannel Notify;
            /** @brief 批次完成后供等待者读取的结果。 */
            FlushResult Result;
            /** @brief 批次结果是否已经发布。 */
            bool Done{false};
        };

        /**
         * @brief 创建连接串行执行域、通知通道和数据面适配器。
         * @param RawValue 非空的根连接载体，按值接收共享所有权。
         * @param MaxStreamsValue 允许占用配额的最大子流数。
         * @param DeferAcceptValue 是否由上层准入后再提交成功响应。
         */
        H2State(Prism::SharedIoTransport RawValue, std::size_t MaxStreamsValue,
            bool DeferAcceptValue = false);

        /** @brief 根连接的串行执行器；缓存类型擦除结果供所有流和操作复用。 */
        const Net::any_io_executor Strand;
        /** @brief 共享持有的根连接载体，关闭时请求取消并关闭。 */
        Prism::SharedIoTransport Raw;
        /** @brief 允许同时占用准入配额的最大子流数。 */
        const std::size_t MaxStreams;
        /** @brief 由服务端初始化的 HTTP/2 帧、流和流控会话。 */
        std::shared_ptr<Prism::Http2::Session> Session;
        /** @brief root 自有 accept loop 在 catalog 登记后才提交 :status 200。 */
        std::atomic<bool> DeferAccept{false};
        /** @brief 唤醒等待接收入向流的调用者。 */
        Net::experimental::channel<void(boost::system::error_code)> Notify;
        /** @brief 唤醒子流退休泵检查待处理状态。 */
        Net::experimental::channel<void(boost::system::error_code)> RetirementNotify;
        /** @brief 唤醒接收额度及控制帧刷新泵。 */
        Net::experimental::channel<void(boost::system::error_code)> ReceiveFlushNotify;
        /** @brief 唤醒等待已接纳子流终态进展的排空操作。 */
        StreamDrainChannel StreamDrainNotify;
        /** @brief 运行结束时关闭，用于唤醒等待运行完成的调用者。 */
        Net::experimental::channel<void(boost::system::error_code)> RunCompletionNotify;
        /** @brief 标记接入队列需要再次检查，避免单槽通知合并后漏唤醒。 */
        std::atomic<bool> NotifyPending{false};
        /** @brief 标记退休泵存在尚待处理的唤醒请求。 */
        std::atomic<bool> RetirementPending{false};
        /** @brief 标记需要扫描可退休的子流。 */
        std::atomic<bool> StreamRetirementPending{false};
        /** @brief 标记接收处理产生的待刷新输出。 */
        std::atomic<bool> ReceiveFlushPending{false};
        /** @brief 标记子流终态或排空进展需要重新检查。 */
        std::atomic<bool> StreamDrainPending{false};
        /** @brief 当前执行接收等待的调用数；退出时递减并通知接收者。 */
        std::atomic<std::size_t> AcceptWaiters{0};
        /** @brief 串行化根会话排空尝试的单槽门。 */
        std::shared_ptr<DrainChannel> DrainGate;
        /** @brief 串行化收集帧和写出操作的单槽门。 */
        std::shared_ptr<FlushChannel> FlushGate;
        /** @brief 等待写门闩的调用共享一个批次，不持有已经开始写入的批次。 */
        std::shared_ptr<FlushBatch> PendingFlush;
        /** @brief 持有写门闩的协程会继续收集待发帧；失败由对应调用者处理。 */
        std::atomic<bool> FlushInProgress{false};
        /** @brief 底层写失败后，后续写者必须收到相同失败，不能把已收集帧误报成功。 */
        std::optional<FlushResult> FlushFailure;
        /** @brief 当前连接数据面；运行时可替换为选定的传输。 */
        std::shared_ptr<Prism::Transport::ByteStream> Plane;
        /** @brief 等待交付给接收者的入向子流队列。 */
        std::deque<std::shared_ptr<Http2Stream>> Incoming;
        /** @brief 按 HTTP/2 流标识保存尚未退休的子流。 */
        std::map<std::int32_t, std::shared_ptr<Http2Stream>> Streams;
        /** @brief 待处理为 REFUSED_STREAM 的流标识队列。 */
        std::deque<std::int32_t> DeferredRefusedStreams;
        /** @brief 跟踪退休泵、接收刷新泵和子流控制任务。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 启动跟踪任务时使用的父任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
        /** @brief 记录根会话的第一个失败。 */
        Prism::Fault::FailState FirstFailure;
        /** @brief 记录主动关闭期间的取消原因，供未退休时返回。 */
        Prism::Fault::FailState CloseCancellation;
        /** @brief 记录向子流传播的首个连接终态原因。 */
        Prism::Fault::FailState ConnectionTerminal;
        /** @brief 跨执行域发布已请求关闭，先于串行域关闭处理。 */
        std::atomic<bool> CloseRequested{false};
        /** @brief 串行域已开始连接关闭处理；不表示资源已排空。 */
        bool Closed{false};
        /** @brief 子流退休泵已成功登记的标记。 */
        bool RetirementPumpStarted{false};
        /** @brief 最近一次根会话排空中跟踪任务是否已排空。 */
        bool TasksDrained{false};
        /** @brief 底层载体已关闭且其活动已退休的检查结果。 */
        bool RawDrained{false};
        /** @brief 服务端运行入口是否已发布完成通知。 */
        std::atomic<bool> RunCompleted{false};
        /** @brief 运行、任务、子流及底层载体是否满足退休条件。 */
        std::atomic<bool> Retired{false};

        /**
         * @brief 处理请求头，校验 CONNECT 并按配额接纳或拒绝子流。
         * @param StreamId 请求所属的 HTTP/2 流标识。
         * @param Headers 调用期间借用的请求头。
         * @param EndStream 请求头是否同时结束对端发送方向。
         */
        auto OnHeaders(std::int32_t StreamId, const Prism::Http2::HeaderList& Headers, bool EndStream)
            -> void;

        /**
         * @brief 将接收数据送入子流，或尝试按延迟策略计入已消费额度。
         * @param StreamId 数据所属的 HTTP/2 流标识。
         * @param Data 调用期间借用的数据；接收时复制到子流。
         * @note 产生窗口更新时请求异步刷新。
         */
        auto OnData(std::int32_t StreamId, std::span<const std::byte> Data)
            -> void;

        /**
         * @brief 向已登记子流传播远端结束或重置。
         * @param Closure 调用期间借用的流终态事件；未知流会被忽略。
         */
        auto OnRemoteClose(const Prism::Http2::StreamReceiveClosure& Closure)
            -> void;

        /** @brief 处理队列中待拒绝的流；重置失败时记录原因。 */
        auto ApplyRefusedStreams()
            -> void;

        /**
         * @brief 从待接收队列移除指定流并解除其待交付标记。
         * @param StreamId 要移除的流标识。
         */
        auto RemoveIncoming(std::int32_t StreamId)
            -> void;

        /**
         * @brief 检查指定流是否仍在待接收队列。
         * @param StreamId 要查询的流标识。
         * @return 队列中存在时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsIncoming(std::int32_t StreamId) const
            -> bool;

        /** @brief 标记接收队列需检查并尝试唤醒接收者。 */
        auto NotifyAccept() noexcept
            -> void;

        /**
         * @brief 启动流退休与接收额度刷新任务；登记失败时关闭会话并返回错误。
         * @return 已启动或登记成功时返回空结果；状态无效或登记失败时返回错误。
         */
        auto StartRetirementPump()
            -> std::expected<void, Failure>;

        /**
         * @brief 驱动可退休子流的终态排空和移除。
         * @return 等待泵退出；连接关闭且无待处理流控制时结束。
         */
        [[nodiscard]] auto RunRetirementPump()
            -> Net::awaitable<void>;

        /**
         * @brief 响应接收处理的刷新请求并记录非关闭取消的失败。
         * @return 等待刷新泵在连接关闭后退出。
         */
        [[nodiscard]] auto RunReceiveFlushPump()
            -> Net::awaitable<void>;

        /** @brief 请求退休任务重新检查流状态；不等待流退休。 */
        auto QueueRetirement()
            -> void;

        /** @brief 请求刷新待发送的接收额度；不等待写入完成。 */
        auto QueueReceiveFlush()
            -> void;

        /** @brief 标记子流排空进展并尝试唤醒等待者。 */
        auto NotifyStreamDrain()
            -> void;

        /**
         * @brief 移除仍与指定对象匹配的子流并通知接收者。
         * @param StreamId 要退休的流标识。
         * @param Stream 调用期间借用的子流共享句柄。
         */
        auto RetireStream(std::int32_t StreamId, const std::shared_ptr<Http2Stream>& Stream)
            -> void;

        /**
         * @brief 保存第一个失败，忽略成功值和后续失败。
         * @param Value 待记录的失败值。
         */
        auto RecordFailure(Failure Value) noexcept
            -> void;

        /**
         * @brief 保存首个失败形式的连接终态。
         * @param Value 待记录的连接终态；成功值被忽略。
         */
        auto RecordConnectionTerminal(Failure Value) noexcept
            -> void;

        /**
         * @brief 读取关闭时应传播给子流的连接终态。
         * @return 已记录的终态；没有终态时返回 EOF。
         */
        [[nodiscard]] auto ConnectionCloseFailure() const noexcept
            -> Failure;

        /**
         * @brief 区分主动关闭导致的取消和其他失败。
         * @param Value 待分类的结果；关闭期间的连接重置被忽略。
         */
        auto RecordCloseCancellation(Failure Value) noexcept
            -> void;

        /**
         * @brief 关闭并排空根会话及其资源。
         * @return 排空成功返回空结果；失败返回已记录原因或 Blocked。
         * @note 是否退休须另行查询。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 等待子流终态并排空可退休子流的活动。
         * @return 全部处理完成且流表为空时返回 true；排空失败或仍有流时返回 false。
         */
        [[nodiscard]] auto DrainStreams()
            -> Net::awaitable<bool>;

        /**
         * @brief 重试关闭根载体并等待其活动排空。
         * @return 载体关闭且活动已退休时返回 true，否则返回 false；失败另行记录。
         */
        [[nodiscard]] auto DrainRaw()
            -> Net::awaitable<bool>;

        /** @brief 按运行完成、任务排空、流表为空及载体退休状态更新退休标记。 */
        auto RefreshRetirement() noexcept
            -> void;

        /** @brief 发布运行完成标记并关闭通知通道。 */
        auto NotifyRunCompleted() noexcept
            -> void;

        /**
         * @brief 在运行尚未标记完成时等待通知。
         * @return 等待通知结束；调用方须再检查运行完成标记。
         */
        [[nodiscard]] auto WaitForRunCompletion()
            -> Net::awaitable<void>;

        /**
         * @brief 通过当前数据面写完缓冲。
         * @param Data 须保持有效且不变至协程完成。
         * @return 等待后成功无值；写入或进度无效时返回错误，失败前可能已有部分数据写出。
         */
        [[nodiscard]] auto WriteAll(std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 保留状态直到写入完成，并在连接 strand 上交付共享批次回执。
         * @return 等待本批次写入尝试结束并返回结果；失败时包含原因及关闭取消标记。
         */
        [[nodiscard]] auto Flush()
            -> Net::awaitable<FlushResult>;

        /** @brief 请求关闭共享连接和子流；物理排空由 Drain 完成。 */
        auto Close()
            -> void;

    private:
        /**
         * @brief 持有根状态并在连接串行域执行或等待共享刷新。
         * @param Owner 按值持有的根会话状态。
         * @param StrandBound 为 true 时表示已进入连接串行执行域。
         * @return 等待批次完成后返回刷新结果或失败。
         */
        [[nodiscard]] static auto FlushOwned(std::shared_ptr<H2State> Owner, bool StrandBound)
            -> Net::awaitable<FlushResult>;

        /**
         * @brief 等待已有刷新批次交付结果。
         * @param Batch 等待期间须保持有效的批次共享句柄引用。
         * @return 等待完成后返回批次结果；通知失败时返回错误。
         */
        [[nodiscard]] static auto WaitForFlushBatch(const std::shared_ptr<FlushBatch>& Batch)
            -> Net::awaitable<FlushResult>;

        /**
         * @brief 按子流数和待发字节探测是否合并相邻刷新。
         * @return 等待一次探测完成；条件不满足或处于退避时直接完成。
         */
        [[nodiscard]] auto CoalesceImmediateFlush()
            -> Net::awaitable<void>;

        /**
         * @brief 发布批次结果并唤醒所有等待者。
         * @param Batch 调用期间借用的批次共享句柄。
         * @param Result 按值复制到批次的刷新结果。
         */
        auto CompleteFlushBatch(const std::shared_ptr<FlushBatch>& Batch, const FlushResult& Result)
            -> void;

        /** @brief 最近一次合并探测是否命中相邻输出。 */
        bool CoalescingActive_{false};
        /** @brief 连续未命中的合并探测次数。 */
        std::uint8_t CoalescingMisses_{0U};
        /** @brief 退避期间距离再次探测还需经过的合格刷新次数。 */
        std::uint16_t CoalescingReprobeCountdown_{0U};
    };
} // namespace Prism::Mux::H2Mux
