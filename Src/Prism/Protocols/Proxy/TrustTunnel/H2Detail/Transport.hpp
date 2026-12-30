/**
 * @file Transport.hpp
 * @brief TrustTunnel HTTP/2 CONNECT 流的 IoTransport owner。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Http2
{
    /** @brief 提供 HTTP/2 流状态和窗口账目的会话。 */
    class Session;

    namespace Detail
    {
        /** @brief 负责 HTTP/2 帧收集和物理写出的写泵。 */
        class WirePump;
    } // namespace Detail
} // namespace Prism::Http2

namespace Prism::Trusttunnel::Detail
{

    namespace Net = boost::asio;

    /** @brief 把实际消费的字节归还给 HTTP/2 会话和写泵。 */
    struct H2Credit;

    /**
     * @brief 将 HTTP/2 DATA 映射为 Prism::IoTransport 的双向流 owner。
     * @details 管理接收队列、写入与关闭状态。
     */
    class H2Carrier final : public Prism::IoTransport
    {
    public:
        /**
         * @brief HTTP/2 DATA 写入回调。
         * @param 1 目标流标识。
         * @param 2 仅在等待期间借用的待写字节。
         * @return 等待 DATA 交付或返回协议、流控和写泵错误。
         */
        using WriteCb = std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(std::int32_t,
            std::span<const std::byte>)>;

        /**
         * @brief HTTP/2 流发送结束回调。
         * @param 1 目标流标识。
         * @return 等待 END_STREAM 交付或返回错误。
         */
        using FinishCb =
            std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(std::int32_t)>;

        /**
         * @brief 底层 传输 同步关闭回调。
         * @return 成功表示关闭请求已受理，否则返回首个失败。
         */
        using CloseCb = std::function<std::expected<void, Prism::Fault::Failure>()>;

        /**
         * @brief 已消费接收信用的异步归还回调。
         * @param 1 HTTP/2 流标识。
         * @param 2 已消费的字节数。
         * @return 等待信用账目更新和控制帧刷新结束。
         */
        using ConsumeCb = std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(
            std::int32_t, std::size_t)>;

        /**
         * @brief 丢弃未交付接收数据的同步信用归还回调。
         * @param 1 HTTP/2 流标识。
         * @param 2 被丢弃的字节数。
         * @return 成功表示信用账目和控制帧请求已受理。
         */
        using DiscardCb =
            std::function<std::expected<void, Prism::Fault::Failure>(std::int32_t, std::size_t)>;

        /** @brief 配置 HTTP/2 承载的执行器与回调。 */
        struct Options final
        {
            /** @brief transport 全部异步操作使用的执行器。 */
            Net::any_io_executor Executor;

            /** @brief 普通 DATA 写入回调。 */
            WriteCb Write;

            /** @brief END_STREAM 写入回调。 */
            FinishCb Finish;

            /** @brief 底层 传输 关闭回调；为空时不重复关闭物理层。 */
            CloseCb Close;

            /** @brief 已读数据的异步信用归还回调。 */
            ConsumeCb Consume;

            /** @brief 丢弃数据的同步信用归还回调。 */
            DiscardCb Discard;
        };

        /**
         * @brief 创建 HTTP/2 CONNECT 流 transport。
         * @param Value 按值移交的执行器和读写关闭回调。
         */
        explicit H2Carrier(Options Value);

        /**
         * @brief 取得 transport 使用的执行器。
         * @return 构造时保存执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override;

        /**
         * @brief 读取一部分已解出的流数据。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收读取字节数和结果。
         * @details 已接收数据先于读终态交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 写入一部分流数据。
         * @param Buffer 调用方只读缓冲，借用至 Handler 开始执行。
         * @param Handler 接收写入字节数和结果。
         * @details 未绑定流时先缓冲，写入按队列顺序推进。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 提交 HTTP/2 CONNECT 写半关闭。
         * @param Handler 接收半关闭结果。
         * @details 失败时封止本地传输。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 本地封止并请求承载关闭。
         * @return 成功返回空结果，关闭回调失败时返回错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 可重复取消：与本地封止同一路径，不宣称底层已经关闭。
         * @return 与 Close 相同的控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 排队提交本端 END_STREAM。
         * @return 等待结束请求完成；未连接、重复发起或写入失败时返回错误。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 获取下一层非空载体。
         * @return 本 transport 没有下一层，固定返回空指针。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoTransport* override;

        /**
         * @brief 获取下一层非空载体。
         * @return 本 transport 没有下一层，固定返回空指针。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoTransport* override;

        /**
         * @brief 复制一帧 DATA 到接收队列。
         * @param Data 仅同步借用并复制的 DATA。
         * @details 超限或关闭时丢弃数据并归还接收信用。
         */
        void Push(std::span<const std::byte> Data);

        /** @brief 记录远端 END_STREAM，并在已排队数据之后交付 EOF。 */
        void NotifyEof();

        /**
         * @brief 记录 stream RESET 或协议失败并唤醒挂起读取。
         * @param Failure 触发终态的失败。
         */
        auto NotifyError(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 锁存底层读取终态并排空既有 DATA。
         * @param Failure 排空后交付的读取终态。
         */
        auto NotifyReadTerminal(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 处理 stream RESET 并先交付已接收数据再交付终态。
         * @param Failure RESET 转换出的读取失败。
         */
        auto NotifyReset(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 输出失败关闭写队列，已接收前缀仍先于错误交付。
         * @param Failure 输出路径的首个失败。
         */
        auto NotifyOutputFailure(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 查询是否正在排空已接收前缀后的读终态。
         * @return DrainTerminal 已设置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainTerminalPending() const noexcept
            -> bool;

        /**
         * @brief 判断底层只关闭读方向时是否继续保留 传输 写侧。
         * @return 读终态为 EOF 且正在排空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadHalfClosed() const noexcept
            -> bool;

        /**
         * @brief 查询是否已观察对端结束并发起本端结束。
         * @return 两个标志均已设置时返回 true，否则返回 false。
         * @details 此状态不证明结束帧已写出。
         */
        [[nodiscard]] auto ExchangeComplete() const noexcept
            -> bool;

        /**
         * @brief 根据读终态决定是否提前关闭物理 传输。
         * @return 关闭回调的首个失败；无失败时返回成功值。
         */
        auto CloseCarrierForReadTerminal()
            -> Prism::Fault::Failure;

        /**
         * @brief 将尚未绑定的 transport 关联到 HTTP/2 流。
         * @param StreamId 新建 CONNECT 流的标识。
         * @details 只接受首次绑定；绑定后提交此前缓存的写入。
         */
        void BindStream(std::int32_t StreamId);

        /**
         * @brief 保存 CONNECT authority。
         * @param Authority 按值移交的授权目标字符串。
         */
        auto SetAuthority(std::string Authority)
            -> void;

        /**
         * @brief 借用 CONNECT authority。
         * @return transport 存活期间有效的字符串视图。
         */
        [[nodiscard]] auto Authority() const
            -> std::string_view;

        /**
         * @brief 获取直接驱动传输协程的中继流。
         * @return 成功返回持有本传输的中继流；关闭、终态或创建失败时为空。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /** @brief 绑定的 HTTP/2 流标识；负值表示尚未绑定。 */
        std::int32_t StreamId_{-1};

        /** @brief 已认证 CONNECT 请求的 authority。 */
        std::string Authority_;

    private:
        friend struct Http2TransportWriterTestAccess;

        /** @brief 保存一次写入的字节数和错误。 */
        struct WriteResult final
        {
            /** @brief 本次成功提交的字节数。 */
            std::size_t Bytes{0};

            /** @brief 本次写入的首个失败。 */
            Prism::Fault::Failure Failure;
        };

        /**
         * @brief 获取本传输的共享 owner。
         * @return 指向本传输的共享指针。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<H2Carrier>;

        /** @brief 本地封止并唤醒写请求；读终态排空期间保留接收通知。 */
        auto CloseLocal()
            -> void;

        /** @brief 丢弃不再交付的接收块并归还未由 H2 reset 归还的信用。 */
        auto DiscardReceive()
            -> void;

        /**
         * @brief 归还指定数量的未消费接收信用。
         * @param Bytes 要丢弃并归还的字节数。
         */
        auto DiscardCredit(std::size_t Bytes)
            -> void;

        /** @brief 幂等调用底层关闭回调并保留首个失败。 */
        auto CloseCarrier()
            -> void;

    public:
        /**
         * @brief 同步读取已缓冲的流数据并归还接收信用，无数据时返回空值。
         * @param[out] Buffer 接收数据。
         * @return 命中同步读取或终态时返回结果，否则返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadPartialSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 读取已接收的流数据。
         * @param[out] Buffer 接收数据，须保持有效至协程结束。
         * @param[out] Error 接收读取错误，须保持有效至协程结束。
         * @return 等待读取结束，交付已读取字节数。
         * @details 已接收数据先于底层读终态交付。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 将数据交给绑定前缓冲或写队列。
         * @param Buffer 待写字节，须保持有效且不变至协程结束。
         * @return 等待写入尝试结束，交付字节数和失败信息。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 请求写半关闭；失败时封止本地传输。
         * @return 等待结束请求完成，失败时返回对应错误。
         */
        [[nodiscard]] auto ShutdownPartial()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 保存 HTTP/2 承载读取的 owner 与缓冲。 */
        struct ReadInput final
        {
            /** @brief 读取完成前保持 transport 存活。 */
            std::shared_ptr<H2Carrier> Owner;

            /** @brief 借用至读取完成回调的接收缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存 HTTP/2 承载写入的 owner 与缓冲。 */
        struct WriteInput final
        {
            /** @brief 写入完成前保持 transport 存活。 */
            std::shared_ptr<H2Carrier> Owner;

            /** @brief 借用至写入完成回调的只读数据。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 保存 HTTP/2 承载关闭写端的 owner。 */
        struct ShutdownInput final
        {
            /** @brief 半关闭完成前保持 transport 存活。 */
            std::shared_ptr<H2Carrier> Owner;
        };

        /** @brief 在承载执行器上执行 HTTP/2 流读取。 */
        struct ReadWork final
        {
            /**
             * @brief 在 transport 执行器上驱动一次读取。
             * @tparam State 组合异步操作的内部状态类型。
             * @param Operation 正在配置的异步操作状态。
             * @param Input 持有 owner 并借用缓冲的读取输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void;
        };

        /** @brief 在承载执行器上执行 HTTP/2 流写入。 */
        struct WriteWork final
        {
            /**
             * @brief 在 transport 执行器上驱动一次写入。
             * @tparam State 组合异步操作的内部状态类型。
             * @param Operation 正在配置的异步操作状态。
             * @param Input 持有 owner 并借用数据的写入输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void;
        };

        /** @brief 在承载执行器上关闭 HTTP/2 流写端。 */
        struct ShutdownWork final
        {
            /**
             * @brief 在 transport 执行器上驱动写半关闭。
             * @tparam State 组合异步操作的内部状态类型。
             * @param Operation 正在配置的异步操作状态。
             * @param Input 持有 owner 的半关闭输入。
             */
            template <class State>
            auto operator()(State Operation, ShutdownInput Input) const
                -> void;
        };

        /**
         * @brief 通过 co_composed 发起成员异步操作。
         * @tparam Work 组合操作的工作类型。
         * @tparam Input 按值移交的工作输入类型。
         * @param Value 移交给工作项的输入。
         * @param Handler 接收最终 IoResult 的完成回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void;

        /** @brief 容量为一带结果的写入完成信号。 */
        using WriteSignal = Net::experimental::channel<void(boost::system::error_code, WriteResult)>;

        /** @brief 保存创建 HTTP/2 流写入请求的参数。 */
        struct WriteRequestOptions;

        /** @brief 持有排队写入的数据及完成信号。 */
        struct WriteRequest;

        /**
         * @brief 将绑定前缓存的数据转成已绑定流的写请求。
         * @param Data 按值移交的缓存字节。
         */
        void QueuePendingWrite(std::vector<std::byte> Data);

        /** @brief 在无 writer 运行且队列非空时启动写循环。 */
        void StartWriter();

        /**
         * @brief 以给定失败完成全部排队写入。
         * @param Failure 交付给每个等待者的失败。
         */
        auto FailQueued(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 合并 writer completion，必要时移交下一任 writer。
         * @param Exception writer 协程完成异常；空值表示正常退出。
         */
        auto CompleteWriter(std::exception_ptr Exception) noexcept
            -> void;

        /**
         * @brief 顺序执行当前写入队列直到失败或清空。
         * @return 等待每个 DATA 或 END_STREAM 请求完成；失败时关闭本地 transport。
         */
        auto WriteLoop()
            -> Net::awaitable<void>;

        /** @brief transport 全部异步操作的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 普通 DATA 写入回调。 */
        WriteCb WriteFunction_;

        /** @brief END_STREAM 写入回调。 */
        FinishCb FinishFunction_;

        /** @brief 底层物理 传输 关闭回调。 */
        CloseCb CloseFunction_;

        /** @brief 已读数据信用归还回调。 */
        ConsumeCb ConsumeFunction_;

        /** @brief 未读数据信用丢弃回调。 */
        DiscardCb DiscardFunction_;

        /** @brief 从已缓冲队列复制字节并回收空块，返回实际复制字节数。 */
        [[nodiscard]] auto DrainRxInto(std::span<std::byte> Buffer) noexcept
            -> std::size_t;

        /** @brief 归还已读取字节的接收信用；优先走同步路径。 */
        [[nodiscard]] auto ReturnReadCreditSync(std::size_t Bytes) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 单执行域唤醒读取等待者的轻量通道。 */
        using Channel = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 单槽接收通知信号。 */
        Channel Notify_;

        /** @brief 已接收、尚未消费的合并数据块队列。 */
        std::deque<std::vector<std::byte>> Rx_;

        /** @brief 复用的接收块池（最多保留 4 块），关闭时释放。 */
        std::vector<std::vector<std::byte>> SpareRxPool_;

        /** @brief 队首接收块中已交付的偏移。 */
        std::size_t ReadOffset_{0};

        /** @brief 尚未消费的接收字节总数。 */
        std::size_t BufferedBytes_{0};

        /** @brief 单流允许缓存的最大接收字节数。 */
        static constexpr std::size_t ReceiveLimit = 1024U * 1024U;

        /** @brief 流绑定前累计的待写数据。 */
        std::vector<std::byte> PendingWrite_;

        /** @brief 尚未由 writer 取出的写入请求队列。 */
        std::deque<std::shared_ptr<WriteRequest>> WriteQueue_;

        /** @brief writer 当前持有的写入请求。 */
        std::shared_ptr<WriteRequest> ActiveWrite_;

        /** @brief 首个输出失败。 */
        Prism::Fault::Failure WriteFailure_;

        /** @brief writer 协程是否正在运行。 */
        bool WriterRunning_{false};

        /** @brief 本地是否已封止读写入口。 */
        bool Closed_{false};

        /** @brief 本端 END_STREAM 是否已请求。 */
        bool Finished_{false};

        /** @brief 是否已观察远端 END_STREAM。 */
        bool RemoteEnded_{false};

        /** @brief 是否已向读取入口交付 EOF。 */
        bool Eof_{false};

        /** @brief EOF 是否等待已排队接收块交付。 */
        bool EofPending_{false};

        /** @brief 是否先交付已接收前缀再交付读终态。 */
        bool DrainTerminal_{false};

        /** @brief RESET 路径是否已由 H2 层归还全部信用。 */
        bool CreditReturnedOnReset_{false};

        /** @brief 底层关闭回调是否已调用。 */
        bool CloseCarrierInvoked_{false};

        /** @brief 读取入口当前返回的原生终态。 */
        std::error_code TerminalError_;

        /** @brief 排空接收前缀后交付的项目失败。 */
        std::optional<Prism::Fault::Failure> ReadTerminalFailure_;

        /** @brief 底层关闭回调的首个失败。 */
        Prism::Fault::Failure CloseFailure_;
    };

} // namespace Prism::Trusttunnel::Detail

#include <Prism/Protocols/Proxy/TrustTunnel/H2Detail/Credit.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/H2Detail/Transfer.hpp>
