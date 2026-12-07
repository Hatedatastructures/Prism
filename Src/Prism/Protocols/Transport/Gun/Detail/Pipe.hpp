/**
 * @file Pipe.hpp
 * @brief 标准 gRPC message stream 到 Prism IoTransport 的 owner。
 */
#pragma once
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/MessageParser.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Gun::Grpc::Detail
{
    /** @brief 创建并绑定 gRPC 流包装的工厂。 */
    class GrpcFactory;

    /** @brief 启动并回收 gRPC 读写驱动的执行器。 */
    struct GrpcDriver;

    /**
     * @class GrpcPipe
     * @brief 将标准 gRPC message stream 映射为 Prism IoTransport。
     * @details 上层读取连续的消息载荷。
     */
    class GrpcPipe final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 查询本层异步操作使用的串行执行器。
         * @return 底层串行执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Prism::IoTransport::Executor();
        }

        /**
         * @brief 查询本层与下层共享的活动状态。
         * @return 共享持有的组合活动状态。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 查询关闭回执是否由准入 owner 外部交付。
         * @return 恒为 true，关闭回执由外部准入 owner 交付。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 读取一部分已解析的消息载荷。
         * @param[out] Buffer 接收缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收读取字节数和终态的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将消息载荷构建并装配为 HTTP/2 数据。
         * @param Buffer 输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收已装配载荷的字节数或失败原因的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 发送本地 trailers 并结束本地流；读取方向仍然可用。
         * @param Handler 接收尾部写出结果的回调；重复调用共享完成结果。
         * @note 写出完成不表示对端已处理尾部。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 封止本地状态并交付底层关闭。
         * @return 底层命令接管结果；实际退出由 Activity()->Drain() 另行等待。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 可重复取消底层挂起操作并唤醒本层等待者。
         * @return 底层命令接管结果；不宣称已经关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 设置下层的操作超时。
         * @param Timeout 超时值。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override
        {
            Lower_->SetTimeout(Timeout);
        }

        /**
         * @brief 查询本层和下层是否仍可读写。
         * @return 本层未关闭且下层开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_ && Lower_->IsOpen();
        }

        /**
         * @brief 借用下层载体。
         * @return 下层载体指针；使用期间须保持本载体存活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Lower_.get();
        }

    private:
        /** @brief 公共读取操作的串行生命周期状态。 */
        enum class PublicReadState : std::uint8_t
        {
            /** @brief 当前没有公共读取。 */
            Idle,
            /** @brief 一个公共读取正在等待或交付。 */
            Active,
            /** @brief 当前公共读取已请求取消。 */
            Canceled,
        };

        friend class GrpcFactory;
        friend struct GrpcDriver;

        /**
         * @brief 一次性发布流的 ready 结果。
         * @param Failure 成功或失败结果。
         */
        auto SignalReady(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 关闭、排空并退休失败的接纳对象。
         * @param Admission 当前流的接纳对象。
         * @param Cause 触发退休的原因。
         * @return 等待一次退休尝试并返回首个失败；未完成的资源可能继续重试。
         */
        [[nodiscard]] auto RetireFailure(Prism::Contract::InboundAdmission Admission,
            Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 等待并取出一段已解析的 payload。
         * @param[out] Buffer 接收数据的调用方缓冲，须保持有效至等待结束。
         * @param[out] Error 写入终态或失败，须保持有效至等待结束。
         * @return 等待后返回复制字节数；可能同时带取消错误。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 构建并提交一段 payload。
         * @param Buffer 只借用至等待返回的输入载荷。
         * @param[out] Error 写入失败或取消原因，须保持有效至等待结束。
         * @return 等待装配完成后返回已提交字节数。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>;

        /** @brief 保存一次 gRPC 读取的 owner 和借用缓冲。 */
        struct GrpcRead final
        {
            /** @brief 异步操作期间保持 GrpcPipe 存活。 */
            std::shared_ptr<GrpcPipe> Owner;
            /** @brief 接收 payload 的调用方缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存一次 gRPC 写入的 owner 和借用缓冲。 */
        struct GrpcWrite final
        {
            /** @brief 异步操作期间保持 GrpcPipe 存活。 */
            std::shared_ptr<GrpcPipe> Owner;
            /** @brief 只借用至写入完成的输入载荷。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 驱动 gRPC 流的一次异步读取。 */
        struct ReadWork final
        {
            /**
             * @brief 执行一次组合读取。
             * @tparam State Asio 组合操作状态类型。
             * @param[in,out] Operation 当前组合操作状态。
             * @param Input 读取 owner 和借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, GrpcRead Input) const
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

        /** @brief 驱动 gRPC 流的一次异步写入。 */
        struct WriteWork final
        {
            /**
             * @brief 执行一次组合写入。
             * @tparam State Asio 组合操作状态类型。
             * @param[in,out] Operation 当前组合操作状态。
             * @param Input 写入 owner 和借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, GrpcWrite Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /**
         * @brief 使用组合操作驱动一次 I/O。
         * @tparam Work 组合操作实现类型。
         * @tparam Input 操作输入值类型。
         * @param Value 移交的操作输入。
         * @param Handler 接收一次 I/O 结果的完成回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 创建流包装并绑定下层、配置和 wire 数据面。
         * @param Lower 下层载体，由本对象共享持有。
         * @param ConfigValue gRPC 路径和消息上限配置。
         * @param Endpoint 接管后的唯一 HTTP/2 wire 数据面。
         */
        GrpcPipe(Prism::SharedIoTransport Lower, Config ConfigValue,
            std::shared_ptr<Prism::Transport::ByteStream> Endpoint);

        /**
         * @brief 保留写泵失败并按读向终态选择关闭路径。
         * @param Failure 写泵报告的首个失败。
         */
        auto HandleWireFailure(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 处理目标流响应头字段。
         * @param StreamId 收到头字段的流 ID。
         * @param Headers 解析后的头字段。
         * @param EndStream 头字段是否结束远端发送方向。
         */
        auto HandleHeaders(const std::int32_t StreamId, const H2::HeaderList& Headers, const bool EndStream)
            -> void;

        /**
         * @brief 解析目标流的数据消息。
         * @param StreamId 收到 DATA 的流 ID。
         * @param Data 只借用至本函数返回的 DATA 载荷。
         */
        auto HandleData(const std::int32_t StreamId, const std::span<const std::byte> Data)
            -> void;

        /**
         * @brief 处理目标流的远端关闭。
         * @param Closure 流 ID、关闭类别和 HTTP/2 错误码。
         */
        auto HandleStreamClose(const H2::StreamReceiveClosure& Closure)
            -> void;

        /** @brief 锁存读解析失败并唤醒调用者；已接纳的消息仍可先交付。 */
        auto FinishReadFailure()
            -> void;

        /** @brief 封止写泵；有在途事件时请求取消，回执仍由写泵交付。 */
        auto StopWritesForReadFailure() noexcept
            -> void;

        /**
         * @brief 运行到读驱动退出。
         * @return 读循环建立失败、收到终态或关闭后完成。
         */
        [[nodiscard]] auto ReadLoop()
            -> Net::awaitable<void>;

        /**
         * @brief 等待关闭信号并排空写泵。
         * @return 写泵真实退休后完成。
         */
        [[nodiscard]] auto WriteLoop()
            -> Net::awaitable<void>;

        /**
         * @brief 一次性交付所有写半关闭回执。
         * @param Failure 尾字段提交的最终结果。
         */
        auto CompleteWriteShutdown(Prism::Fault::Failure Failure)
            -> void;

        /** @brief 下层载体，由本包装共享持有。 */
        Prism::SharedIoTransport Lower_;
        /** @brief 本层、下层和关闭回执的组合活动状态。 */
        std::shared_ptr<GrpcAction> Activity_;
        /** @brief gRPC 路径和消息上限配置。 */
        Config Config_;
        /** @brief 解析入站帧并生成出站控制帧的会话。 */
        std::shared_ptr<H2::Session> Session_;
        /** @brief 整块 wire 写泵：DATA 装配、控制帧、close_notify 与 TLS 数据面的唯一 owner。 */
        std::shared_ptr<Prism::Http2::Detail::WirePump> Wire_;
        /** @brief 流握手首次结果的等待通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Ready_;

        /** @brief 有新的消息或读向终态时唤醒公共读取。 */
        Net::experimental::channel<void(boost::system::error_code)> RxNotify_;
        /** @brief 关闭信号通道：唤醒写驱动执行泵排水。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> CloseNotify_;
        /** @brief 将 HTTP/2 DATA 解析为 gRPC 消息。 */
        MsgDecoder Decoder_;
        /** @brief 等待公共读取交付的已解析消息。 */
        std::deque<std::vector<std::byte>> RxQueue_;
        /** @brief 队首消息已交付的字节偏移。 */
        std::size_t RxOffset_{0};
        /** @brief 已握手流的读向终态；队列耗尽前不封止 wrapper。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_;
        /** @brief 同次 Feed 中的 gRPC 解析错误，始终优先于下层终态。 */
        Prism::Fault::Failure ProcessingFailure_{};
        /** @brief response writer 失败；只在 read terminal 后延迟 wrapper 关闭。 */
        Prism::Fault::Failure WriterFailure_{};
        /** @brief 写半关闭请求的最终结果。 */
        Prism::Fault::Failure ShutdownFailure_{};
        /** @brief 等待写半关闭结果的完成回调。 */
        std::deque<Completion> ShutdownWaiters_;
        /** @brief 一次性绑定单个公共读操作的取消状态；IoTransport 要求读向串行发起。 */
        std::atomic<PublicReadState> PublicReadState_{PublicReadState::Idle};
        /** @brief 已握手的目标 HTTP/2 流 ID；未绑定为 -1。 */
        std::int32_t StreamId_{-1};
        /** @brief 首次流握手是否已成功。 */
        bool ReadyOk_{false};
        /** @brief 首次流握手结果是否已发布。 */
        bool ReadySignaled_{false};
        /** @brief 下层读请求是否正在等待。 */
        bool ReadInFlight_{false};
        /** @brief 是否已请求取消当前下层读取。 */
        bool CancelPendingRead_{false};
        /** @brief 写泵是否已报告失败。 */
        bool WriterFailed_{false};
        /** @brief 入站消息是否已识别为 TUN 信封。 */
        bool TunEnvelope_{false};
        /** @brief 是否已请求本地写半关闭。 */
        bool LocalEnded_{false};
        /** @brief 写半关闭是否已完成并缓存结果。 */
        bool ShutdownFinished_{false};
        /** @brief 是否已收到远端 END_STREAM。 */
        bool RemoteEnded_{false};
        /** @brief 是否已收到远端 RST_STREAM。 */
        bool ResetReceived_{false};
        /** @brief 本包装是否已开始关闭。 */
        bool Closed_{false};
        /**
         * @brief 将失败记录到活动 owner。
         * @param Failure 要记录的失败。
         */
        auto RecordFailure(const Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 记录控制命令失败。
         * @param Result 控制命令结果；仅失败分支被记录。
         */
        auto RecordControlFailure(const Prism::IoTransport::ControlResult& Result) noexcept
            -> void;
    };

} // namespace Prism::Gun::Grpc::Detail
