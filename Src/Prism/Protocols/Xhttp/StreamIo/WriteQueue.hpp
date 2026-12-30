/**
 * @file WriteQueue.hpp
 * @brief XHTTP Stream-one 写队列与 END_STREAM 管理。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail::Detail
{
    /**
     * @brief 在单个执行器上按序提交 DATA 和 END_STREAM。
     * @details 非原子状态须在关联执行器串行访问。
     * @note 关闭队列不关闭底层载体；载体由外层持有者关闭。
     */
    class WriteQueue final : public std::enable_shared_from_this<WriteQueue>
    {
    public:
        /** @brief 绑定流前允许暂存的最大待写字节数。 */
        static constexpr std::size_t MaxPreBindPendingBytes = 256U * 1024U;

        /** @brief 写半关闭的控制结果。 */
        using WriteResult = std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 向指定流提交一段借用 DATA。
         * @param 1 已绑定流的标识。
         * @param 2 借用的只读字节，须保持有效且不变至回调的协程结束。
         * @return 等待回调结束并交付实际写入字节数与失败。
         */
        using WriteCallback =
            std::function<Net::awaitable<Prism::IoResult>(std::int32_t, std::span<const std::byte>)>;

        /**
         * @brief 向指定流提交 END_STREAM。
         * @param 1 发起写半关闭的流标识。
         * @return 等待回调结束；成功表示 END_STREAM 已由回调处理。
         */
        using FinishCallback = std::function<Net::awaitable<WriteResult>(std::int32_t)>;

        /**
         * @brief 接收队列首个串行写失败。
         * @param 1 触发关闭的 typed failure。
         */
        using FailureCallback = std::function<void(Prism::Fault::Failure)>;

        /**
         * @brief 构造写队列。
         * @param Executor 队列和写入任务使用的执行器。
         * @param Write 提交 DATA 的异步回调；为空时写入返回 NotConnected。
         * @param Finish 提交 END_STREAM 的异步回调；为空时 Finish 返回 NotConnected。
         */
        WriteQueue(Net::any_io_executor Executor, WriteCallback Write, FinishCallback Finish);

        /**
         * @brief 按序暂存或提交 DATA。
         * @param Data 借用的载荷，须保持有效且不变直到本次等待结束。
         * @return 等待本次请求结束，交付已接受或实际写入的字节数及失败。
         * @details 取消等待不改写已受理请求；绑定前和排队时复制。
         * @note 直接写入保留调用者地址；绑定前和排队写入使用自有副本。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Data)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 排入并等待 END_STREAM，结束本端写方向但保留读取方向。
         * @return 等待结束表示 END_STREAM 回调已退出；失败时返回对应错误。
         * @details 仅首次有效；后续返回 NotConnected。
         * @note 流绑定前调用会记录并在绑定后随暂存载荷排入；不关闭底层载体。
         * @note 取消只结束等待，已入队结束请求继续。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 绑定 HTTP/2 流并提交此前暂存的载荷与待发送的 END_STREAM。
         * @param StreamId 要绑定的流标识。
         * @param Failure 接收首次写入失败的回调。
         * @details 绑定前的载荷和结束请求按序排入写队列。
         * @note 队列已关闭或已绑定时不执行操作；回调至多调用一次。
         */
        void BindStream(std::int32_t StreamId, FailureCallback Failure);

        /**
         * @brief 停止接收新写入并使尚未活动的排队请求失败。
         * @details 首次调用清空绑定前缓冲；活动请求继续完成。
         * @note 重复调用不等待活动写入；底层载体由外层关闭。
         */
        void Close();

        /**
         * @brief 关闭队列并等待写入任务退出。
         * @return 完成时返回空值；写入或等待失败时返回错误。
         * @details 排空后返回已记录的首个写失败。
         * @note 取消只结束本次等待，已提交的关闭状态保留。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询队列是否已关闭且全部写入任务已退出。
         * @return 已退出时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 向等待者交付写入字节数及失败的一次性通道。 */
        using CompletionChannel =
            Net::experimental::channel<void(boost::system::error_code, std::size_t, Prism::Fault::Failure)>;

        /** @brief 在队列退休或状态变化时唤醒等待者的通道。 */
        using IdleChannel = Net::experimental::channel<void(boost::system::error_code)>;

        /**
         * @brief 保存一次流写入命令及完成方式。
         * @details Data 在直接调用时借用；排队前会复制。
         */
        struct WriteCommand final
        {
            /** @brief 接收本次写入的流标识。 */
            std::int32_t StreamId;

            /** @brief 借用的只读载荷；直接执行期间保持有效。 */
            std::span<const std::byte> Data;

            /** @brief 是否提交 END_STREAM 而非 DATA。 */
            bool EndStream;

            /** @brief 是否创建完成通道并等待实际回调结果。 */
            bool AwaitCompletion;
        };

        /** @brief 保存排队流写入的拥有型数据和完成通知。 */
        struct QueuedWrite final
        {
            /** @brief 接收本次写入的流标识。 */
            std::int32_t StreamId;

            /** @brief 与调用者存储分离的拥有型载荷。 */
            std::vector<std::byte> Data;

            /** @brief 是否提交 END_STREAM 而非 DATA。 */
            bool EndStream;

            /** @brief 可选的单次完成通道。 */
            std::shared_ptr<CompletionChannel> Completion;
        };

        /** @brief 保存流写入请求的拥有型数据和完成通道。 */
        struct WriteRequest final
        {
            /**
             * @brief 复制命令载荷并创建请求。
             * @param Executor 完成通道使用的执行器。
             * @param Command 待复制并排队的写入命令。
             */
            WriteRequest(Net::any_io_executor Executor, WriteCommand Command);

            /** @brief 接收本次写入的流标识。 */
            std::int32_t StreamId;

            /** @brief 独立于调用者的拥有型载荷。 */
            std::vector<std::byte> Data;

            /** @brief 是否提交 END_STREAM 而非 DATA。 */
            bool EndStream{false};

            /** @brief 可选的等待完成通道。 */
            std::shared_ptr<CompletionChannel> Done;
        };

        /**
         * @brief 创建未连接 failure。
         * @return 原生 not_connected 映射后的 failure。
         */
        [[nodiscard]] static auto NotConnected() noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 分类当前活动异常。
         * @return 转换后的 typed failure。
         * @note 仅在异常处理期间调用。
         */
        [[nodiscard]] static auto ExceptionFailure() noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 判断当前写能否直接借用调用者 span。
         * @return 无运行中写入且队列为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanWriteDirect() const noexcept
            -> bool;

        /**
         * @brief 将命令复制到拥有型队列并等待完成。
         * @param Command 待复制并排队的写入命令。
         * @return 等待此请求结束，交付字节数及失败。
         * @details 等待取消不撤销已入队请求；分配失败会关闭队列。
         */
        [[nodiscard]] auto Enqueue(WriteCommand Command)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 直接执行一次借用写入并屏蔽等待取消。
         * @param Command 携带借用载荷的写入命令。
         * @return 等待底层回调退栈，交付物理字节数及结果。
         * @details 取消在物理完成之后作为 Canceled 返回。
         */
        [[nodiscard]] auto WriteDirect(WriteCommand Command)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 执行一次直接写入并通知完成通道。
         * @param Command 携带借用载荷的写入命令。
         * @param Completion 接收一次写入结果。
         * @return 等待调用回调并交付终态后完成。
         */
        auto RunDirectWriter(WriteCommand Command, std::shared_ptr<CompletionChannel> Completion)
            -> Net::awaitable<void>;

        /**
         * @brief 排入一份拥有型写入。
         * @param Value 待复制、排队并可选通知的写入。
         */
        void QueueWrite(QueuedWrite Value);

        /** @brief 在尚无写任务时启动串行写循环。 */
        void StartWriter();

        /**
         * @brief 以同一失败清空全部未活动请求。
         * @param Failure 交付给每个完成通道的失败。
         */
        void FailQueued(Prism::Fault::Failure Failure);

        /**
         * @brief 锁存首个失败并一次性通知绑定时回调。
         * @param Failure 要锁存和通知的失败；成功值被忽略。
         */
        void NotifyFailure(Prism::Fault::Failure Failure) noexcept;

        /**
         * @brief 串行执行拥有型写入直到队列为空或首次失败。
         * @return 等待写循环退休；每个请求通过自身通道交付结果。
         */
        auto WriteLoop()
            -> Net::awaitable<void>;

        /**
         * @brief 接收写循环完成并锁存异常终态。
         * @param Exception 写循环未捕获异常；为空表示正常退出。
         */
        auto CompleteWriteLoop(std::exception_ptr Exception) noexcept
            -> void;

        /** @brief 按关闭和任务状态刷新退休快照。 */
        auto RefreshRetired() noexcept
            -> void;

        /** @brief 尝试唤醒一个退休等待者。 */
        auto NotifyIdle() noexcept
            -> void;

        /** @brief 收尾一次直接写入，衔接后续队列或发布失败状态。 */
        [[nodiscard]] auto CompleteDirectWrite(std::size_t Written, Prism::Fault::Failure PhysicalFailure)
            -> Prism::IoResult;

        /** @brief 队列及写入任务使用的执行器。 */
        Net::any_io_executor Ex_;

        /** @brief 提交 DATA 的异步回调。 */
        WriteCallback Write_;

        /** @brief 提交 END_STREAM 的异步回调。 */
        FinishCallback Finish_;

        /** @brief 绑定时安装的一次性失败回调。 */
        FailureCallback Failure_;

        /** @brief 退休状态变化时唤醒 Drain 的单槽通道。 */
        std::shared_ptr<IdleChannel> Idle_;

        /** @brief 直接屏蔽写路径复用的单槽完成通道，关闭时释放。 */
        std::shared_ptr<CompletionChannel> DirectCompletion_;

        /** @brief 流绑定前暂存的拥有型载荷。 */
        std::vector<std::byte> Pending_;

        /** @brief 等待串行执行的拥有型写入请求。 */
        std::deque<std::shared_ptr<WriteRequest>> WriteQueue_;

        /** @brief 已从队列取出且尚未退栈的活动请求。 */
        std::shared_ptr<WriteRequest> ActiveRequest_;

        /** @brief 已绑定流标识；负值表示尚未绑定。 */
        std::int32_t StreamId_{-1};

        /** @brief 是否有串行写协程正在运行。 */
        bool WriterRunning_{false};

        /** @brief 是否已拒绝新请求并封止队列。 */
        bool Closed_{false};

        /** @brief 是否已开始本端 END_STREAM。 */
        bool Finished_{false};

        /** @brief 是否在流绑定前已请求本端 END_STREAM。 */
        bool PendingFinish_{false};

        /** @brief 关闭且全部拥有型写入退栈的可观察快照。 */
        std::atomic<bool> Retired_{false};

        /** @brief 队列锁存的首个 typed failure。 */
        Prism::Fault::FailState FirstFailure_;
    };
} // namespace Prism::Xhttp::Detail::Detail
