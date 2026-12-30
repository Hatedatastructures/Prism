/**
 * @file Io.hpp
 * @brief XHTTP Stream-one 双向传输 owner。
 * @details 读取 DATA 并在流匹配前缓冲写入。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Types.hpp>
#include <Prism/Protocols/Xhttp/StreamIo/WriteQueue.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{
    /** @brief 向对端声明的最大 DATA 帧尺寸，单位为字节。 */
    inline constexpr std::uint32_t WideDataFrameBytes = 65'536U;
    /** @brief 向对端声明的初始流接收窗口，单位为字节。 */
    inline constexpr std::uint32_t WideReceiveStreamWindow = 4U * 1024U * 1024U;
    /** @brief 启用宽 DATA 帧和接收窗口的 SETTINGS 项。 */
    inline constexpr std::array<h2::SettingsEntry, 2> WideDataSettings{
        h2::SettingsEntry{h2::SettingsMaxFrameSize, WideDataFrameBytes},
        h2::SettingsEntry{h2::SettingsInitialWindowSize, WideReceiveStreamWindow}};

    /**
     * @class StreamIo
     * @brief XHTTP Stream-one 的 IoTransport 传输。
     * @details 流绑定前缓冲写入，绑定后串行提交。
     * @note 除 Executor() 外的状态变更和关闭操作必须在 Executor() 上调用；
     *       CloseOwner 也只在该 executor 上通知拥有者。
     */
    class StreamIo final : public IoTransport
    {
    public:
        /** @brief Stream-one 写半关闭的控制结果。 */
        using WriteResult = std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 向已绑定流提交借用 DATA 的异步回调。
         * @param 1 已绑定流的标识。
         * @param 2 借用的只读字节，须保持有效且不变至回调的协程结束。
         * @return 等待回调结束并交付实际写入字节数与失败。
         */
        using WriteCb = Detail::WriteQueue::WriteCallback;

        /**
         * @brief 向指定流提交 END_STREAM 的异步回调。
         * @param StreamId 发起写半关闭的流标识。
         * @return 等待 END_STREAM 处理结束；成功无值，失败时返回原因。
         */
        using FinishCb = std::function<Net::awaitable<WriteResult>(std::int32_t StreamId)>;

        /**
         * @brief 请求外层 owner 关闭其实际载体。
         * @return 关闭请求成功时返回成功值，失败时返回外层关闭错误。
         * @details 封止路径至多调用一次。
         */
        using CloseCb = std::function<Prism::Fault::Failure()>;

        /**
         * @brief 同步归还已读取数据所占的接收信用。
         * @param 1 本次实际交付的接收字节数。
         * @return 信用归还与控制帧移交成功返回空值；失败时返回原因。
         */
        using ConsumeCb = std::function<WriteResult(std::size_t)>;

        /** @brief 保存 Stream-one 传输使用的执行器和数据面回调。 */
        struct Options final
        {
            /** @brief 传输、写队列和通知通道使用的执行器。 */
            Net::any_io_executor Executor;

            /** @brief 向已绑定流提交 DATA 的回调。 */
            WriteCb Write;

            /** @brief 向已绑定流提交 END_STREAM 的回调。 */
            FinishCb Finish;

            /** @brief 本地封止后请求外层 owner 关闭的回调。 */
            CloseCb CloseOwner;

            /** @brief 读取交付后归还接收信用的回调。 */
            ConsumeCb Consume;
        };

        /**
         * @brief 创建 Stream-one 传输及写队列。
         * @param Value 按值移交的执行器和数据面回调。
         */
        explicit StreamIo(Options Value);

        /**
         * @brief 获取传输绑定的执行器。
         * @return 本传输所有状态操作使用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override;

        /**
         * @brief 获取首个完整 typed close failure。
         * @return 首个关闭失败；尚未失败时返回成功值。
         */
        [[nodiscard]] auto CloseFailure() const noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 保留首个完整 typed close failure。
         * @param Failure 待保留的首因；成功值被忽略。
         */
        auto RecordCloseFailure(const Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 在传输执行器上发起一次部分读取。
         * @param[out] Buffer 借用的写入缓冲，须保持有效至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 在传输执行器上发起一次部分写入。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 在传输执行器上发起写方向半关闭。
         * @param Handler 一次性完成回调，接收零字节及关闭结果。
         * @details 成功后停止写入并保留读取方向。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 封止本地读写并请求外层 owner 关闭。
         * @return 首次或重复关闭的成功值，或外层关闭错误。
         * @note 不等待写队列或底层载体的物理退休。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 以关闭路径请求外层取消。
         * @return 首次或重复取消的成功值，或外层关闭错误。
         * @note 可重复调用；不宣称底层已经完成关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 排入并等待 END_STREAM。
         * @return 等待 END_STREAM 回调结束；成功无值，失败时返回原因。
         * @note 取消只结束等待，已入队请求继续。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 等待写队列及活动写协程退栈。
         * @return 等待完成时返回成功或首个写失败。
         * @note 取消只结束等待，关闭状态保留。
         */
        [[nodiscard]] auto DrainWriter()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询写队列的物理退休快照。
         * @return 已关闭且无待处理或在途写入时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WriterIsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取可变下层载体。
         * @return 本层无下层时返回空。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoTransport* override;

        /**
         * @brief 获取只读下层载体。
         * @return 本层无下层时返回空。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoTransport* override;

        /**
         * @brief 暂存一段已解出的 DATA。
         * @param Data 同步借用的只读载荷；函数返回后不再持有。
         * @details 未消费总量超过接收上限时关闭传输。
         * @note 分配失败可能传播。
         */
        void Push(std::span<const std::byte> Data);

        /**
         * @brief 记录并排队对端 END_STREAM。
         * @details 仅首个 EOF 生效，排在已接收 DATA 之后。
         */
        void NotifyEof();

        /**
         * @brief 将 H2 reset 或协议终态传给读取方向。
         * @param ErrorCode 对端或协议错误；零值按 ProtocolError 处理。
         */
        void NotifyError(std::error_code ErrorCode);

        /**
         * @brief 标记输出失败前须先交付已接收 DATA。
         * @details 仅开放的读取方向接受该标记。
         */
        void PreserveAcceptedDataForOutputFailure();

        /**
         * @brief 以 typed failure 处理串行 wire writer 失败。
         * @param Failure 输出失败；必要时保留其中原生错误。
         */
        void NotifyOutputFailure(Prism::Fault::Failure Failure);

        /**
         * @brief 先锁存输出失败，再调用实际关闭 owner。
         * @tparam CloseOwner 外层关闭 callable 类型。
         * @param Failure 要锁存并转交读取方向的失败。
         * @param CloseOwnerFunction 实际资源关闭函数；异常可传播。
         */
        template <typename CloseOwner>
        void HandleOutputFailure(Prism::Fault::Failure Failure, CloseOwner&& CloseOwnerFunction)
        {
            NotifyOutputFailure(Failure);
            CloseOwnerFunction();
        }

        /**
         * @brief 锁存底层读终态并进入排空模式。
         * @param Failure 读取终态；成功值按 WouldBlock 记录。
         * @details 已接收 DATA 会先交付，再暴露终态。
         */
        void NotifyReadTerminal(Prism::Fault::Failure Failure);

        /**
         * @brief 查询读取终态排空是否已锁存。
         * @return NotifyReadTerminal 已接受终态时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainTerminalPending() const noexcept
            -> bool;

        /**
         * @brief 绑定 h2 流并刷新匹配前的写缓冲。
         * @param StreamId 要绑定的流标识。
         * @details 关闭、已有终态或已绑定时不执行操作。
         */
        void BindStream(std::int32_t StreamId);

        /**
         * @brief 获取直接驱动传输协程的中继流。
         * @return 成功返回持有本传输的中继流；关闭、终态或创建失败时为空。
         * @details 中继流共享本传输执行器，并保持 owner 存活。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /** @brief 当前匹配的流标识；负值表示尚未绑定。 */
        std::int32_t StreamId_{-1};

    public:
        /**
         * @brief 读取通知块，保留终止错误、EOF 与短读语义。
         * @param[out] Buffer 接收数据，须保持有效至协程结束。
         * @param[out] ErrorCode 接收读取错误，须保持有效至协程结束。
         * @return 等待读取结束，交付已复制字节数；失败时另写 ErrorCode。
         * @details 底层读终态等待已接收数据排空。
         * @note 等待可被调用方取消；信用失败可伴随非零短读返回。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 经写队列提交数据。
         * @param Buffer 待写字节，须保持有效且不变至协程结束。
         * @param[out] Failure 接收写入错误，须保持有效至协程结束。
         * @return 等待写入结束，交付字节数；等待完成前不得改变 Buffer。
         * @details 直接写等待被屏蔽；排队等待可由调用方取消。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, Prism::Fault::Failure& Failure)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 请求写半关闭并等待 END_STREAM 处理。
         * @return 等待结束后交付失败信息，成功时为空错误。
         * @details 成功后结束写方向，读取方向仍可使用。
         * @note 未绑定、关闭或读方向已有终态时返回对应错误。
         */
        [[nodiscard]] auto ShutdownPartial()
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 尝试同步读取已缓冲的流数据并归还接收信用，无数据时返回空值。
         * @param[out] Buffer 接收数据。
         * @return 命中同步读取或终态时返回结果，否则返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadPartialSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>;

    private:
        /**
         * @brief 获取本传输的共享 owner。
         * @return 指向本传输的共享指针。
         * @note 调用前本对象须已由 shared_ptr 管理。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<StreamIo>;

        /**
         * @brief 本地封止读写并通知外层 owner。
         * @return 首次或重复关闭的成功值，或外层关闭错误。
         * @details 取消通知通道并关闭拥有型写队列。
         */
        auto CloseLocal()
            -> ControlResult;

        /**
         * @brief 同步复制当前已就绪的接收片段。
         * @param[out] Buffer 接收字节的缓冲，仅在本调用期间借用。
         * @return 实际复制的字节数；终态留给下一次读取。
         */
        [[nodiscard]] auto CopyReady(std::span<std::byte> Buffer)
            -> std::size_t;

        /** @brief 持有流传输及借用的读取缓冲；缓冲须有效至完成处理返回。 */
        struct ReadInput final
        {
            /** @brief 操作期间保持存活的传输 owner。 */
            std::shared_ptr<StreamIo> Owner;

            /** @brief 借用至完成处理返回的可写缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有流传输及借用的写入缓冲；缓冲须有效且不变至完成处理返回。 */
        struct WriteInput final
        {
            /** @brief 操作期间保持存活的传输 owner。 */
            std::shared_ptr<StreamIo> Owner;

            /** @brief 借用至完成处理返回的只读缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 持有发起写方向半关闭的流传输。 */
        struct ShutdownInput final
        {
            /** @brief 半关闭期间保持存活的传输 owner。 */
            std::shared_ptr<StreamIo> Owner;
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

        /** @brief 在传输执行器上推进写方向半关闭并交付结果。 */
        struct ShutdownWork final
        {
            /**
             * @brief 执行一次写方向半关闭。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 半关闭期间保持存活的传输 owner。
             */
            template <class State>
            auto operator()(State Operation, ShutdownInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Failure = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ShutdownPartial(), Net::deferred);
                co_return std::tuple{Prism::IoResult{0, Failure}};
            }
        };

        /**
         * @brief 以组合操作运行读取、写入或半关闭工作。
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

        /** @brief 单执行域唤醒读取等待者的轻量通知通道。 */
        using ChannelType = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 传输和通知通道使用的执行器。 */
        Net::any_io_executor Ex_;

        /** @brief 串行 DATA、END_STREAM 与退休的写队列。 */
        std::shared_ptr<Detail::WriteQueue> Writer_;

        /** @brief 请求外层 owner 关闭实际载体的回调。 */
        CloseCb CloseOwner_;

        /** @brief 唤醒读取等待者的单槽信号通道。 */
        ChannelType Notify_;

        /** @brief 已接收、尚未消费的合并数据块队列。 */
        std::deque<std::vector<std::byte>> Rx_;

        /** @brief 复用的接收块池（最多保留 4 块），关闭时释放。 */
        std::vector<std::vector<std::byte>> SpareRxPool_;

        /** @brief 队首接收块中下一个待交付位置。 */
        std::size_t RxOffset_{0};

        /** @brief 当前、溢出及通道中尚未交付的字节总数。 */
        std::size_t BufferedBytes_{0};

        /** @brief 读取交付后归还接收信用的可选回调。 */
        ConsumeCb ConsumeCredit_;

        /** @brief 单条 XHTTP 流允许暂存的未消费字节上限。 */
        static constexpr std::size_t ReceiveLimit = 1024U * 1024U;

        /** @brief 是否已本地封止读写。 */
        bool Closed_{false};

        /** @brief 是否已向调用者交付对端 EOF。 */
        bool Eof_{false};

        /** @brief 是否尚有 EOF 排在现有接收数据之后。 */
        bool EofPending_{false};

        /** @brief 是否已登记至少一次对端 EOF。 */
        bool RemoteEofSeen_{false};

        /** @brief 是否在保留已有 DATA 的终态排空模式。 */
        bool DrainTerminal_{false};

        /** @brief 输出失败时是否先保留已接收 DATA。 */
        bool PreserveAcceptedDataForOutputFailure_{false};

        /** @brief 锁存的底层读取终态。 */
        std::error_code TerminalError_;

        /** @brief 首个完整 typed close failure。 */
        Prism::Fault::Failure CloseFailure_;

        /**
         * @brief 一次性调用外层关闭回调并锁存结果。
         * @return 回调成功或未安装时为空；失败或异常时返回 typed cause。
         */
        auto NotifyOwnerClose() noexcept
            -> Prism::Fault::Failure;
    };

} // namespace Prism::Xhttp::Detail
