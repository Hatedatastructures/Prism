/**
 * @file Io.hpp
 * @brief XHTTP Stream-up 和 Packet-up 的逻辑双向传输。
 * @note 读侧接收下行 DATA，写侧通过回调提交上行数据。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{

    /**
     * @brief XHTTP Split 模式的逻辑双向传输。
     * @note 关闭时封止本地队列，并通过回调请求外层 owner 关闭。
     */
    class SplitIo final : public IoTransport
    {
    public:
        /** @brief Split 写方向的控制结果。 */
        using WriteResult = std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 提交一段借用上行载荷。
         * @param 1 借用的只读载荷，须保持有效且不变至等待结束。
         * @return 等待上行回调结束；成功无值，失败时返回原因。
         */
        using WriteCb = std::function<Net::awaitable<WriteResult>(std::span<const std::byte>)>;

        /**
         * @brief 请求外层 owner 关闭对应请求载体。
         * @return 关闭请求成功时返回成功值，失败时返回外层关闭错误。
         * @details 本地关闭路径至多调用一次。
         */
        using CloseCb = std::function<Prism::Fault::Failure()>;

        /**
         * @brief 创建 Split 传输。
         * @param Executor 本地操作使用的执行器。
         * @param WriteFunction 提交上行数据的异步回调。
         * @param CloseFunction 请求外层关闭的回调。
         */
        SplitIo(Net::any_io_executor Executor, WriteCb WriteFunction, CloseCb CloseFunction);

        /**
         * @brief 获取 Split 传输执行器。
         * @return 本地队列和组合操作使用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override;

        /**
         * @brief 获取首个 typed close failure。
         * @return 首个关闭失败；尚未失败时返回成功值。
         */
        [[nodiscard]] auto CloseFailure() const noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 在 Split 执行器上发起一次部分读取。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 在 Split 执行器上发起一次部分写入。
         * @param Buffer 借用的只读载荷，须保持有效且不变至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief split 模式 wire 不携带独立写方向 END_STREAM，半关闭按已交付返回。
         * @param Handler 接收零字节及成功结果的完成回调。
         * @details 总是异步交付成功；不发送 END_STREAM。
         * @note 调用者不得据此断言对端已收到半关闭；反向读取保持可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 封止本地读写并请求外层 owner 关闭。
         * @return 首次或重复关闭的成功值，或外层关闭错误。
         * @note 不等待写协程或底层载体物理退休。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 以本地关闭路径请求外层取消。
         * @return 首次或重复取消的成功值，或外层关闭错误。
         * @note 可重复调用；不宣称底层已经完成关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 将接收到的数据复制到读队列。
         * @param Data 调用期间借用的输入；空数据或已终止时不入队。
         * @note 通道无法接收时会关闭传输；分配失败可能传播。
         */
        void Push(std::span<const std::byte> Data);

        /** @brief 标记远端输入结束，并在排空已接收数据后交付 EOF。 */
        void NotifyEof();

        /**
         * @brief 记录终止错误并唤醒等待中的操作。
         * @param ErrorCode 错误码；为空时使用 protocol_error。
         * @note 已观察到远端结束时，先交付排队数据再交付错误。
         * @note 未观察到远端结束时立即终止读取并失败写队列。
         */
        void NotifyError(std::error_code ErrorCode);

        /**
         * @brief 锁存底层读终态，并在排空已接收数据后交付。
         * @param Failure 终态错误；成功值会替换为 WouldBlock。
         * @details 同时失败尚未活动的排队写入。
         */
        void NotifyReadTerminal(Prism::Fault::Failure Failure);

        /**
         * @brief 查询是否已锁存延迟交付的读终态。
         * @return 标志已设置时为 true，否则为 false。
         */
        [[nodiscard]] auto DrainTerminalPending() const noexcept
            -> bool;

        /**
         * @brief 等待串行写协程退栈并交付首个写失败。
         * @return 写循环空闲时返回空结果；通道等待失败返回原生错误。
         */
        [[nodiscard]] auto DrainWriter()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询串行写队列是否已完全退休。
         * @return 已关闭、无活动写协程且写队列为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WriterIsRetired() const noexcept
            -> bool;

    private:
        /**
         * @brief 获取本传输的共享 owner。
         * @return 指向本传输的共享指针。
         * @note 调用前本对象须已由 shared_ptr 管理。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<SplitIo>;

        /**
         * @brief 本地封止读写并一次性通知外层关闭。
         * @return 首次或重复关闭的成功值，或外层关闭错误。
         * @details 取消通知通道并失败排队写入。
         */
        auto CloseLocal()
            -> ControlResult;

        /**
         * @brief 读取一个通知块并复制到调用者缓冲。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至等待结束。
         * @param[out] ErrorCode 接收读取错误，须保持有效至等待结束。
         * @return 等待读取结束，交付本次复制的字节数。
         * @details 非排空错误立即生效；排空终态先交付数据。
         * @note 等待可被调用方取消；EOF 返回零字节且清空错误。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 经串行写队列提交一份拥有型副本。
         * @param Buffer 借用的只读载荷，入队前复制；须保持有效且不变至等待结束。
         * @param[out] Failure 接收写入错误，须保持有效至等待结束。
         * @return 等待请求结束，交付实际接受字节数或 0。
         * @details 取消等待不撤销已入队请求。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, Prism::Fault::Failure& Failure)
            -> Net::awaitable<std::size_t>;

        /** @brief 持有拆分传输及借用的读取缓冲；缓冲须有效至完成处理返回。 */
        struct ReadInput final
        {
            /** @brief 操作期间保持存活的传输 owner。 */
            std::shared_ptr<SplitIo> Owner;

            /** @brief 借用至完成处理返回的可写缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有拆分传输及借用的写入缓冲；缓冲须有效且不变至完成处理返回。 */
        struct WriteInput final
        {
            /** @brief 操作期间保持存活的传输 owner。 */
            std::shared_ptr<SplitIo> Owner;

            /** @brief 借用至完成处理返回的只读缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在传输执行器上推进一次部分读取并交付结果。 */
        struct ReadWork final
        {
            /**
             * @brief 执行一次部分读取。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 传输 owner 及借用的读取缓冲。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /** @brief 在传输执行器上推进一次部分写入并交付结果。 */
        struct WriteWork final
        {
            /**
             * @brief 执行一次部分写入。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 传输 owner 及借用的写入缓冲。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                Prism::Fault::Failure Failure;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer, Failure), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Failure}};
            }
        };

        /**
         * @brief 以组合操作运行读取或写入工作。
         * @tparam Work 接受组合状态和输入的工作类型。
         * @tparam Input 持有 owner 和借用缓冲的输入类型。
         * @param Value 按值移交的工作输入。
         * @param Handler 接收一次 IoResult 的完成回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 交付写入字节数及失败的一次性通道。 */
        using CompletionChannel =
            Net::experimental::channel<void(boost::system::error_code, std::size_t, Prism::Fault::Failure)>;

        /** @brief 保存拆分传输排队写入的拥有型数据和完成通知。 */
        struct WriteRequest final
        {
            /**
             * @brief 复制输入并创建拥有型写请求。
             * @param Executor 完成通道使用的执行器。
             * @param Bytes 要复制的只读载荷。
             */
            WriteRequest(Net::any_io_executor Executor, std::span<const std::byte> Bytes);

            /** @brief 与调用者缓冲分离的拥有型载荷。 */
            std::vector<std::byte> Data;

            /** @brief 接收一次写结果的完成通道。 */
            std::shared_ptr<CompletionChannel> Done;
        };

        /** @brief 在尚无写协程时启动串行写循环。 */
        void StartWriter();

        /**
         * @brief 以同一失败清空全部尚未活动的写请求。
         * @param Failure 交付给每个完成通道的失败。
         */
        void FailQueued(Prism::Fault::Failure Failure);

        /**
         * @brief 至多一次调用外层关闭回调并锁存结果。
         * @return 首个关闭失败；未安装回调或回调成功时返回成功值。
         */
        auto NotifyClose()
            -> Prism::Fault::Failure;

        /**
         * @brief 串行执行拥有型写请求。
         * @return 等待写循环正常退出或首次失败后完成。
         */
        auto WriteLoop()
            -> Net::awaitable<void>;

        /**
         * @brief 接收写循环完成并锁存异常终态。
         * @param Exception 写循环未捕获异常；为空表示正常退出。
         */
        auto CompleteWriteLoop(std::exception_ptr Exception) noexcept
            -> void;

        /** @brief 按序交付接收 DATA 或零长终止标记的通道。 */
        using ChannelType =
            Net::experimental::concurrent_channel<void(boost::system::error_code, std::vector<std::byte>)>;

        /** @brief 本地状态和组合操作使用的执行器。 */
        Net::any_io_executor Ex_;

        /** @brief 提交上行数据的异步回调。 */
        WriteCb WriteFn_;

        /** @brief 一次性请求外层关闭的回调。 */
        CloseCb CloseFn_;

        /** @brief 从 H2 装配侧接收 DATA 与终止标记的通道。 */
        ChannelType Notify_;

        /** @brief 当前正在部分消费的接收数据块。 */
        std::vector<std::byte> RxCurrent_;

        /** @brief RxCurrent_ 中下一个待交付位置。 */
        std::size_t RxOffset_{0};

        /** @brief 等待串行提交的拥有型写请求。 */
        std::deque<std::shared_ptr<WriteRequest>> WriteQueue_;

        /** @brief 是否有串行写协程正在运行。 */
        bool WriterRunning_{false};

        /** @brief 写循环退栈时通知排空等待方的单槽通道。 */
        Net::experimental::channel<void(boost::system::error_code)> WriterDone_;

        /** @brief 已从队列取出且尚未退栈的活动写请求。 */
        std::shared_ptr<WriteRequest> ActiveWriteRequest_;

        /** @brief 是否已本地封止读写。 */
        bool Closed_{false};

        /** @brief 外层关闭回调是否已经调用。 */
        bool CloseNotified_{false};

        /** @brief 首个完整 typed close failure。 */
        Prism::Fault::Failure CloseFailure_;

        /** @brief 是否已向调用者交付对端 EOF。 */
        bool Eof_{false};

        /** @brief 是否尚有 EOF 排在现有接收数据之后。 */
        bool EofPending_{false};

        /** @brief 是否已登记至少一次对端 EOF。 */
        bool RemoteEofSeen_{false};

        /** @brief 是否在保留已有 DATA 的终态排空模式。 */
        bool DrainTerminal_{false};

        /** @brief 锁存的底层读取终态。 */
        std::error_code TerminalError_{};
    };

} // namespace Prism::Xhttp::Detail

namespace Prism::Xhttp::Detail
{
    /** @brief 将拆分模式服务端的 HTTP/2 字节写入 TLS 载体。 */
    struct SplitServerWireWriter final
    {
        /** @brief 写入时锁定的 TLS 载体弱引用。 */
        std::weak_ptr<Prism::Transport::Encrypted> Encrypted;

        /**
         * @brief 写入完整的 HTTP/2 字节序列。
         * @param Data 借用的字节序列，保持有效且不变至操作完成。
         * @return 等待写入结束；成功无值，载体失效或写入失败时返回错误。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Run(Encrypted, Data);
        }

        /**
         * @brief 锁定载体并写入完整的 HTTP/2 字节序列。
         * @param Encrypted 待锁定的 TLS 载体弱引用。
         * @param Data 借用的字节序列，保持有效且不变至操作完成。
         * @return 等待写入结束；成功无值，载体失效或写入失败时返回错误。
         */
        [[nodiscard]] static auto Run(std::weak_ptr<Prism::Transport::Encrypted> Encrypted,
            std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };
} // namespace Prism::Xhttp::Detail
