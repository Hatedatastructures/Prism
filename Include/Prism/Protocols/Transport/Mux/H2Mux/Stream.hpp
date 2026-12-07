/** @file Stream.hpp @brief 标准 HTTP/2 虚拟流的流控、双向终态和 tracked retirement。 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Mux::H2Mux
{
    /**
     * @brief 管理共享 HTTP/2 连接上的单个虚拟流。
     * @note 调用方须保持流对象存活，直至成员协程结束。
     */
    class Http2Stream final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 构造共享 HTTP/2 会话上的虚拟流。
         * @param StateValue 非空会话状态，须包含任务注册表及其回收器。
         * @param StreamIdValue HTTP/2 流标识。
         */
        Http2Stream(std::shared_ptr<H2State> StateValue, std::int32_t StreamIdValue);

        /**
         * @brief 获取流标识。
         * @return HTTP/2 流标识。
         */
        [[nodiscard]] auto StreamId() const noexcept
            -> std::int32_t;

        /**
         * @brief 获取流所属的串行执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 读取一部分虚拟流数据。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收实际字节数和终态；保留的排队数据先于连接终态交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 提交 DATA 并刷新到底层载体。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收已完成字节数和错误；失败前可能已写出部分数据。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 关闭当前虚拟流并尝试提交 END_STREAM。
         * @return 成功表示已处理关闭请求；控制任务提交失败时返回原因。
         * @note 成功不表示控制帧已刷新或流已退休。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 请求当前流的写半关闭。
         * @param Handler 接收 END_STREAM 刷新结果或提交失败原因。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 取消只重置当前流；提交失败返回错误，后续刷新失败由连接记录。
         * @return 重置请求受理时成功，提交失败时返回错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 尝试重置当前流，不取消同连接的其他流。
         * @param ErrorCode 发往对端的 HTTP/2 错误码。
         * @return 已处理请求时返回成功；控制任务提交失败时返回原因。
         * @note 成功不表示 RST_STREAM 已刷新。
         */
        [[nodiscard]] auto StartReset(std::uint32_t ErrorCode)
            -> ControlResult;

        /**
         * @brief 设置共享底层载体的超时，可能影响同一连接上的其他流。
         * @param Timeout 传给底层载体的超时值。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override;

        /**
         * @brief 查询流及其共享连接是否打开。
         * @return 两者均可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override;

        /**
         * @brief 为 relay 获取独占 H2Mux 虚拟流。
         * @return 获取失败返回空指针；适配器销毁前持有本流及 I/O 租约。
         * @note 租约期间通过本流发起的读写和写半关闭会以 WouldBlock 完成。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 查询由本流独占的下层载体。
         * @return 总是返回空指针；根连接由所有子流共享。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            // Raw 是 H2 根与所有虚拟流共享的 传输，不归当前 child 所有。
            return nullptr;
        }

        /**
         * @brief 查询由本流独占的下层载体。
         * @return 总是返回空指针；根连接由所有子流共享。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            // Raw 是 H2 根与所有虚拟流共享的 传输，不归当前 child 所有。
            return nullptr;
        }

        /**
         * @brief 复制入向数据到接收队列。
         * @param Data 调用期间借用的入向数据。
         * @return 已入队时返回 true；流已关闭、远端已关闭或数据为空时返回 false。
         */
        auto Push(std::span<const std::byte> Data)
            -> bool;

        /**
         * @brief 更新入向流是否仍等待上层处理。
         * @param Pending 为 false 时重新检查退休条件。
         */
        auto MarkIncomingPending(bool Pending)
            -> void;

        /**
         * @brief 在流仍可用时提交并刷新 :status 200，随后释放入向待定状态。
         * @return 提交或刷新失败返回错误；流已终止时返回成功且不发送响应。
         */
        [[nodiscard]] auto AcceptRequest()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 远端 END_STREAM 只封止接收；仍须完成本地终态及在途读写。 */
        auto SetRemoteClosed()
            -> void;

        /**
         * @brief 处理对端 RST_STREAM，终止双向协议流。
         * @param ErrorCode 对端发送的 HTTP/2 错误码。
         * @note 已接受的子流可重复读取 ConnectionAborted。
         */
        auto SetRemoteReset(std::uint32_t ErrorCode)
            -> void;

        /**
         * @brief 发布根连接终态。
         * @param Terminal 连接终态；未提供失败时按 EOF 处理。
         * @note 已解除入向待定且尚未确认关闭的流保留排队数据。
         */
        auto SetConnectionClosed(Prism::Fault::Failure Terminal)
            -> void;

    private:
        /** @brief 借用本流的 relay 字节流适配器。 */
        class RelayStream;

        /** @brief 收敛流终态、封止活动并通知退休处理。 */
        auto FinalizeTerminalClose()
            -> void;

        /**
         * @brief 请求基类关闭，并记录提交失败。
         * @return 返回关闭请求的结果；失败时携带错误。
         */
        [[nodiscard]] auto CloseBase()
            -> ControlResult;

        /**
         * @brief 获取流重置时向读写操作交付的错误。
         * @return 本端重置返回 Canceled，否则返回 ConnectionAborted。
         */
        [[nodiscard]] auto PeerResetFailure() const noexcept
            -> Prism::Fault::Failure
        {
            if (LocalReset_)
                return {Prism::Fault::Code::Canceled};
            // HTTP/2 会话对关闭或重置的流统一返回 ConnectionAborted；wire 错误码由会话闭包保留。
            // typed 结果不得携带底层 close/cancel 的 native cause。
            return {Prism::Fault::Code::ConnectionAborted};
        }

    public:
        /**
         * @brief 查询流是否已退休或可以尝试退休。
         * @return 已退休或满足退休条件且上次退休未失败时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanRetire() const noexcept
            -> bool
        {
            return Retired_ || (CanAttemptRetirement() && !RetirementFailed_);
        }

        /**
         * @brief 查询已发布的流终态是否仍等待关闭确认。
         * @return 存在待确认终态且尚未完成终态关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AwaitsTerminalClose() const noexcept
            -> bool
        {
            return StreamTerminalPending_ && !TerminalCloseFinalized_;
        }

        /**
         * @brief 查询流是否满足尝试退休的状态条件。
         * @return 双向终态成立、无待处理控制或入向准入、队列为空且所需终态确认完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanAttemptRetirement() const noexcept
            -> bool;

        /**
         * @brief 查询流是否仍占用并发配额。
         * @return 未退休且双向未终止或接收队列未空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OccupiesQuota() const noexcept
            -> bool
        {
            // 只有本地终态与远端终态都已成立才释放并发 slot。
            return !Retired_ && (!(LocalTerminal_ && RemoteClosed_) || !Rx_.empty());
        }

        /**
         * @brief 查询是否有终止控制帧等待处理。
         * @return FIN 或 RST 尚在处理时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasPendingControl() const noexcept
            -> bool
        {
            return LocalEndPending_ || ResetPending_;
        }

        /**
         * @brief 记录流退休失败。
         * @param Failure 记录到共享连接的失败原因。
         */
        auto MarkRetirementFailed(Prism::Fault::Failure Failure)
            -> void;

        /** @brief 清除上次退休失败标记。 */
        auto MarkRetirementRecovered() noexcept
            -> void
        {
            RetirementFailed_ = false;
        }

        /** @brief 真实读写与控制屏障排空后分离已退休句柄和共享连接 owner。 */
        auto MarkRetired() noexcept
            -> void;

        /**
         * @brief 排空本流活动和终止任务。
         * @return 成功返回空结果；失败返回排空过程中的首个非预期失败。
         * @note 排空成功不代表流已从会话表中移除。
         */
        [[nodiscard]] auto DrainTerminations()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 对延迟归还窗口的会话计入已消费的接收字节。
         * @param Bytes 已消费的字节数。
         */
        auto ConsumeReceived(std::size_t Bytes)
            -> void;

        /** @brief 丢弃接收队列，并按需归还尚未消费的窗口额度。 */
        auto DiscardReceived()
            -> void;

        /** @brief 区分本流待提交的结束和重置控制帧。 */
        enum class ControlKind : std::uint8_t
        {
            /** @brief 发送 END_STREAM 结束本端写入方向。 */
            Fin,
            /** @brief 发送 RST_STREAM 重置流。 */
            Reset
        };

        /** @brief 保存流读取的所有者和借用缓冲。 */
        struct StreamRead final
        {
            /** @brief 保持读写操作的流对象存活。 */
            std::shared_ptr<Http2Stream> Owner;
            /** @brief 读取操作借用的输出缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存流写入的所有者和借用缓冲。 */
        struct StreamWrite final
        {
            /** @brief 保持读写操作的流对象存活。 */
            std::shared_ptr<Http2Stream> Owner;
            /** @brief 写入操作借用的输入缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 保存 HTTP/2 流终止控制所需的状态和参数。 */
        struct ControlRequest final
        {
            /** @brief 控制操作持有的共享连接状态。 */
            std::shared_ptr<H2State> State;
            /** @brief 控制操作持有的流对象。 */
            std::shared_ptr<Http2Stream> Stream;
            /** @brief 跟踪终止控制操作的排空屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;
            /** @brief 目标 HTTP/2 流标识。 */
            std::int32_t Id{0};
            /** @brief 待提交的控制帧种类。 */
            ControlKind Kind{ControlKind::Fin};
            /** @brief 重置帧使用的 HTTP/2 错误码。 */
            std::uint32_t ErrorCode{Prism::Http2::ErrorNoError};
        };

        /** @brief 驱动 HTTP/2 流的一次异步读取。 */
        struct ReadWork final
        {
            /**
             * @brief 驱动一次部分 I/O 并交付字节数和错误。
             * @tparam StateValue 异步组合操作的状态类型。
             * @param Operation 接收完成结果的组合操作状态。
             * @param Input 持有流对象及借用缓冲的操作输入。
             */
            template <class StateValue>
            auto operator()(StateValue Operation, StreamRead Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code ErrorCode;
                std::size_t Count = 0;
                try
                {
                    Count = co_await Net::co_spawn(Input.Owner->Executor(),
                        Input.Owner->ReadPartial(Input.Buffer, ErrorCode), Net::deferred);
                }
                catch (const boost::system::system_error& Exception)
                {
                    ErrorCode = static_cast<std::error_code>(Exception.code());
                }
                catch (const std::system_error& Exception)
                {
                    ErrorCode = Exception.code();
                }
                catch (...)
                {
                    ErrorCode = std::make_error_code(std::errc::io_error);
                }
                auto Failure = Prism::Fault::FromNative(ErrorCode);
                // ConnectionAborted 是 H2 流级 typed 终态，不携带根连接 native cause。
                if (Failure.Code == Prism::Fault::Code::ConnectionAborted)
                    Failure.Native.clear();
                co_return std::tuple{Prism::IoResult{Count, Failure}};
            }
        };

        /** @brief 驱动 HTTP/2 流的一次异步写入。 */
        struct WriteWork final
        {
            /**
             * @brief 驱动一次部分 I/O 并交付字节数和错误。
             * @tparam StateValue 异步组合操作的状态类型。
             * @param Operation 接收完成结果的组合操作状态。
             * @param Input 持有流对象及借用缓冲的操作输入。
             */
            template <class StateValue>
            auto operator()(StateValue Operation, StreamWrite Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code ErrorCode;
                std::size_t Count = 0;
                try
                {
                    Count = co_await Net::co_spawn(Input.Owner->Executor(),
                        Input.Owner->WritePartial(Input.Buffer, ErrorCode), Net::deferred);
                }
                catch (const boost::system::system_error& Exception)
                {
                    ErrorCode = static_cast<std::error_code>(Exception.code());
                }
                catch (const std::system_error& Exception)
                {
                    ErrorCode = Exception.code();
                }
                catch (...)
                {
                    ErrorCode = std::make_error_code(std::errc::io_error);
                }
                auto Failure = Prism::Fault::FromNative(ErrorCode);
                if (Failure.Code == Prism::Fault::Code::ConnectionAborted)
                    Failure.Native.clear();
                co_return std::tuple{Prism::IoResult{Count, Failure}};
            }
        };

        /**
         * @brief 部分读取先排空已收 DATA，再交付 peer reset、连接终态或远端 EOF。
         * @param[out] Buffer 借用至协程完成的接收缓冲。
         * @param[out] ErrorCode 接收读取终态或错误。
         * @return 等待读取完成，返回读取字节数。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 原协程体：部分写入，保留 DATA 提交与 Flush 的完整写入语义。
         * @param Buffer 借用至协程完成且保持不变的待写数据。
         * @param[out] ErrorCode 接收写入错误。
         * @return 等待写入和刷新处理，返回已写入字节数。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 为本流构造终止控制请求。
         * @param Kind 控制帧种类。
         * @param ErrorCode 重置帧使用的 HTTP/2 错误码。
         * @return 持有流、连接和排空屏障的请求。
         */
        [[nodiscard]] auto MakeControlRequest(const ControlKind Kind, const std::uint32_t ErrorCode)
            -> ControlRequest;

        /**
         * @brief 预约并提交受跟踪的终止控制任务。
         * @param Value 按值持有的控制请求。
         * @return 请求受理返回成功；参数无效、屏障封止或提交失败时返回错误。
         */
        [[nodiscard]] static auto SubmitControl(ControlRequest Value)
            -> ControlResult;

        /**
         * @brief 提交终止控制帧并处理刷新结果。
         * @param Request 按值持有的流控制请求。
         * @return 等待控制结果记录和流状态更新结束。
         */
        [[nodiscard]] static auto ProcessControl(ControlRequest Request)
            -> Net::awaitable<void>;

        /**
         * @brief 记录控制任务提交或取消失败并推进相应流终态。
         * @param Kind 失败的控制帧种类。
         * @param Failure 交付或记录的失败原因。
         */
        auto OnControlFailed(ControlKind Kind, Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 向所有等待写半关闭结果的处理器投递结果。
         * @param Failure 写半关闭结果中的错误；成功时为成功状态。
         */
        auto CompletePendingWriteShutdowns(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 在流执行域处理写半关闭请求。
         * @param Handler 接收写半关闭结果的完成处理器。
         */
        auto StartWriteShutdownCore(Completion Handler)
            -> void;

        /**
         * @brief 按控制帧结果更新本流状态和等待者。
         * @param Kind 已处理的控制帧种类。
         * @param Outcome 控制处理及刷新结果。
         */
        auto OnControlCompleted(ControlKind Kind, const std::expected<void, Prism::Fault::Failure>& Outcome)
            -> void;

        /** @brief 满足退休条件时将本流加入共享连接的退休处理。 */
        auto TryQueueRetirement()
            -> void;

        /**
         * @brief 在唯一 stream executor 上发起一次受跟踪的部分 I/O。
         * @tparam Work 执行具体读写的组合操作类型。
         * @tparam Input 操作输入类型。
         * @param Value 按值传入的读写输入。
         * @param Handler 接收 I/O 结果的完成处理器。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 本流读写和控制操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享 HTTP/2 连接状态；退休后释放。 */
        std::shared_ptr<H2State> State_;
        /** @brief 本虚拟流的 HTTP/2 标识。 */
        std::int32_t StreamId_{0};
        /**
         * @brief 在所属执行域唤醒等待者的通道。
         * @details 退休时释放，避免晚于通道服务析构。
         */
        std::unique_ptr<Net::experimental::channel<void(boost::system::error_code)>> Notify_;

        /** @brief 已接收、尚未全部消费的 DATA 块队列。 */
        std::deque<std::vector<std::byte>> Rx_;
        /** @brief 接收队列首块已消费的字节数。 */
        std::size_t RxOffset_{0};
        /** @brief 远端发送方向是否已终止。 */
        bool RemoteClosed_{false};
        /** @brief 本虚拟流是否已关闭。 */
        bool Closed_{false};
        /** @brief 共享根连接是否已发布关闭。 */
        bool ConnectionClosed_{false};
        /** @brief 流终态是否已发布并等待关闭收敛。 */
        bool StreamTerminalPending_{false};
        /** @brief 流终态关闭是否已收敛。 */
        bool TerminalCloseFinalized_{false};
        /** @brief 本流是否已进入 OnClose 并取得关闭处理机会。 */
        bool CloseReceiptAvailable_{false};
        /** @brief 本端结束控制是否已发起或不再需要。 */
        bool FinSent_{false};
        /** @brief 本端 END_STREAM 控制是否仍在处理。 */
        bool LocalEndPending_{false};
        /** @brief 本端 RST_STREAM 控制是否仍在处理。 */
        bool ResetPending_{false};
        /** @brief 是否已收到对端重置。 */
        bool ResetByPeer_{false};
        /** @brief 本端发起的 RST/Cancel 与对端 RST 区分；本地取消按 Canceled 交付。 */
        bool LocalReset_{false};
        /** @brief 本端正常 Close 已封止读取；与远端 EOF 区分。 */
        bool LocalClose_{false};
        /** @brief 对端 RST_STREAM 携带的 HTTP/2 错误码。 */
        std::uint32_t RemoteResetCode_{Prism::Http2::ErrorNoError};
        /** @brief 本端方向是否已达到终态。 */
        bool LocalTerminal_{false};
        /** @brief 本端结束控制是否已成功刷新。 */
        bool LocalEndFlushed_{false};
        /** @brief 入向流是否仍等待接收方作出处理决定。 */
        bool IncomingPending_{true};
        /** @brief 本流是否已加入退休处理队列。 */
        bool RetirementQueued_{false};
        /** @brief 上次退休尝试是否失败。 */
        bool RetirementFailed_{false};
        /** @brief 本流是否已完成退休。 */
        bool Retired_{false};
        /** @brief 根连接关闭时保存的读取终态。 */
        std::optional<Prism::Fault::Failure> ConnectionTerminal_;
        /** @brief 本端结束控制的首次失败。 */
        std::optional<Prism::Fault::Failure> LocalEndFailure_;
        /** @brief 等待本端结束控制结果的写半关闭处理器。 */
        std::vector<Completion> PendingWriteShutdowns_;
        /** @brief 跟踪并排空本流终止控制任务的屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Terminations_;
        /** @brief relay 是否正独占借用本流。 */
        bool RelayBorrowed_{false};
    };
} // namespace Prism::Mux::H2Mux

#include <Prism/Protocols/Transport/Mux/H2Mux/Run.hpp>
