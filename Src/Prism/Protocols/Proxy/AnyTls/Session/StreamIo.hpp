/**
 * @file StreamIo.hpp
 * @brief AnyTLS 虚拟流的拥有型数据队列、整帧输出和受追踪 FIN。
 */
#pragma once
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/State.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <cstring>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 将 AnyTLS 子流队列和帧写入器适配为载体。
     * @note 根状态和子流状态须保持有效至本载体及其操作结束。
     */
    class StreamIo final : public Prism::IoTransport
    {
        /**
         * @brief 选择写关闭回调的失败原因。
         * @param[in,out] Exception 协程异常；非空时被移动并转换。
         * @param Result 协程返回的关闭控制结果。
         * @return 有异常时返回转换结果；否则返回控制失败或成功值。
         */
        [[nodiscard]] static auto ShutdownOutcomeFailure(std::exception_ptr& Exception,
            const Prism::Transport::ByteStream::ControlResult& Result)
            -> Prism::Fault::Failure
        {
            if (Exception)
            {
                return FailureFromException(std::move(Exception));
            }
            if (!Result)
            {
                return Result.error();
            }
            return {};
        }

    public:
        /** @brief 构造子流载体所需的根会话、子流和预读字节。 */
        struct Input final
        {
            /** @brief 非空的根会话，同时提供执行器和帧写入器。 */
            std::shared_ptr<State> Root;
            /** @brief 非空的子流状态，保存队列、FIN 和任务状态。 */
            std::shared_ptr<StreamState> Stream;
            /** @brief 按值移交给载体的目标地址后预读字节。 */
            std::vector<std::byte> Preread;
        };

        /**
         * @brief 创建子流载体。
         * @param Value 按值移交的根会话、子流和预读字节。
         */
        explicit StreamIo(Input Value)
            : Prism::IoTransport(
                  [&Value]() -> Net::any_io_executor
                  {
                      if (Value.Root)
                      {
                          return Value.Root->Executor;
                      }
                      return {};
                  }()),
              Root_(std::move(Value.Root)), Stream_(std::move(Value.Stream)),
              Pending_(std::move(Value.Preread))
        {
        }

        /**
         * @brief 获取根会话执行器。
         * @return 子流使用的执行器。
         */
        auto Executor() const
            -> Net::any_io_executor override
        {
            return Root_->Executor;
        }

        /**
         * @brief 从预读数据或子流队列读取。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收实际字节数和终态的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                StreamRead{std::static_pointer_cast<StreamIo>(IoTransport::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将部分数据作为帧加入写入批次。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收已接纳的载荷字节数或失败原因的回调。
         * @note 入批成功不表示帧已写到下层。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                StreamWrite{std::static_pointer_cast<StreamIo>(IoTransport::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 冲刷已有帧并请求发送 FIN。
         * @param Handler 接收 FIN 写出或失败结果的回调；重复调用共享完成结果。
         * @note 首个调用启动一次冲刷后发送 FIN，其他调用等待同一结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (ShutdownFinished_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, ShutdownFailure_});
                return;
            }
            try
            {
                ShutdownWaiters_.push_back(std::move(Handler));
            }
            catch (...)
            {
                const auto Failure = FailureFromException(std::current_exception());
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Failure});
                return;
            }
            if (ShutdownStarted_)
                return;
            try
            {
                ShutdownStarted_ = true;
                auto Self = std::static_pointer_cast<StreamIo>(IoTransport::shared_from_this());
                Net::co_spawn(Executor(), ShutdownWriteRelay(),
                    [Self](std::exception_ptr Exception, Prism::Transport::ByteStream::ControlResult Result)
                    { Self->CompleteShutdown(ShutdownOutcomeFailure(Exception, Result)); });
            }
            catch (...)
            {
                const auto Failure = FailureFromException(std::current_exception());
                CompleteShutdown(Failure);
            }
        }

        /**
         * @brief 关闭本地读取并异步请求发送 FIN。
         * @return 首次关闭和重复调用均在动作受理后返回成功；FIN 失败通过保存结果交付。
         * @note 本方法不等待 FIN 写出，也不关闭根会话。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (!Closed_)
            {
                Closed_ = true;
                Stream_->CloseInput();
                SendFin();
            }
            return {};
        }

        /**
         * @brief 取消挂起接收。
         * @return 输入通道关闭动作返回后成功；本方法不改变 FIN 状态。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            Stream_->CloseInput();
            return {};
        }

        /**
         * @brief 查询子流是否仍可接纳 I/O。
         * @return 本地未关闭且根会话未停止时返回 true，否则返回 false。
         */
        auto IsOpen() const
            -> bool override
        {
            return !Closed_ && !Root_->Stopping.load();
        }

        /**
         * @brief 创建借用本载体的中继字节流。
         * @return 持有字节流适配器的独占指针。
         * @note 调用方须保活本载体，直到适配器和其操作结束。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

    private:
        friend class RelayIo;

        /**
         * @brief 将一次部分读取映射为中继 I/O 结果。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至等待结束。
         * @return 等待一次部分读取结束并交付字节数及 EOF 或其他失败。
         */
        [[nodiscard]] auto ReadRelay(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            std::error_code Error;
            const auto Count = co_await ReadPartial(Buffer, Error);
            co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
        }

        /**
         * @brief 按 65535 字节上限拆帧并排入写入批次。
         * @param Buffer 输入缓冲，须保持有效且不变至等待结束。
         * @return 等待全部输入进入批次并请求冲刷；失败时可返回部分已接纳字节。
         */
        [[nodiscard]] auto WriteRelay(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            // 窗口级融合：relay 一次交付的读窗口可能覆盖多个 65535 帧；
            // 全部构建进共享批次后末尾只冲刷一次，物理写次数随窗口帧数摊薄。
            if (Closed_ || Stream_->FinSent || Root_->Stopping.load())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            std::size_t Count = 0;
            while (Count < Buffer.size())
            {
                const auto Size = (std::min)(Buffer.size() - Count, std::size_t{65535});
                const auto Result = co_await Root_->Writer->QueueWindow(
                    FrameView{Command::Push, Stream_->Id, Buffer.subspan(Count, Size)},
                    Count + Size == Buffer.size(), std::shared_ptr<const bool>(Stream_, &Stream_->FinSent));
                if (Result.Failure.Failed())
                {
                    if (!(Stream_->FinSent && Result.Failure.Code == Prism::Fault::Code::Canceled))
                    {
                        Root_->RecordTerminalFailure(Result.Failure);
                        Root_->Stop();
                    }
                    co_return Prism::IoResult{Count, Result.Failure};
                }
                Count += Result.PayloadBytes;
            }
            co_return Prism::IoResult{Count, {}};
        }

        /**
         * @brief 冲刷已接纳写入并发送本流 FIN。
         * @return 等待 FIN 写出结束；成功表示物理写出完成，失败时返回首因。
         * @note 新启动的路径禁用取消；已有 FIN 时等待粘滞结果。
         */
        [[nodiscard]] auto ShutdownWriteRelay()
            -> Net::awaitable<Prism::Transport::ByteStream::ControlResult>
        {
            if (Stream_->FinSent)
            {
                const auto Failure = co_await Stream_->WaitFin();
                if (Failure.Failed())
                    co_return std::unexpected(Failure);
                co_return Prism::Transport::ByteStream::ControlResult{};
            }
            if (Root_->Stopping.load())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            Stream_->FinSent = true;
            Prism::Fault::Failure Failure;
            try
            {
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                const auto Flushed = co_await Root_->Writer->Flush();
                if (!Flushed)
                    Failure = Flushed.error();
                else
                {
                    const auto Result = co_await Root_->Writer->Send({Command::Fin, Stream_->Id});
                    Failure = Result.Failure;
                }
            }
            catch (...)
            {
                Failure = FailureFromException(std::current_exception());
            }
            Stream_->CompleteFin(Failure);
            if (Failure.Failed())
            {
                Root_->RecordTerminalFailure(Failure);
                Root_->Stop();
                co_return std::unexpected(Failure);
            }
            co_return Prism::Transport::ByteStream::ControlResult{};
        }

        /**
         * @brief 判断输入关闭是否应触发普通中继双向取消。
         * @param Error 子流接收通道返回的错误。
         * @return 通道关闭、已记录对端 FIN、非嵌套流且根未停止时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ShouldCancelAfterInput(const boost::system::error_code Error) const noexcept
            -> bool
        {
            if (Error != Net::experimental::error::channel_closed)
                return false;
            if (!Stream_->IsInputTerminated())
                return false;
            if (Stream_->Nested)
                return false;
            return !Root_->Stopping.load();
        }

        /**
         * @brief 从预读或子流通道执行一次部分读取。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至等待结束。
         * @param[out] Error 读取终态；EOF 时置 Eof，成功时清零。
         * @return 等待一次复制或终态到达并返回本次字节数；EOF 时可返回零。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            if (Offset_ == Pending_.size())
            {
                Pending_.clear();
                Offset_ = 0;
                if (Closed_)
                {
                    Error = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
                    co_return 0;
                }
                boost::system::error_code Received;
                Pending_ =
                    co_await Stream_->Data->async_receive(Net::redirect_error(Net::use_awaitable, Received));
                if (Received)
                {
                    // 普通 relay 按顺序写完上一段后才再次读；此时才允许 FIN 取消反向任务。
                    if (ShouldCancelAfterInput(Received))
                    {
                        Stream_->Cancel();
                    }
                    Error = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
                    co_return 0;
                }
            }
            const auto Count = (std::min)(Buffer.size(), Pending_.size() - Offset_);
            std::memcpy(Buffer.data(), Pending_.data() + Offset_, Count);
            Offset_ += Count;
            if (Offset_ == Pending_.size())
            {
                // 已复制到调用方的转发缓冲；下一帧从 channel 移交新内存，无需保留旧帧容量。
                std::vector<std::byte>().swap(Pending_);
                Offset_ = 0;
            }
            Error.clear();
            co_return Count;
        }

        /**
         * @brief 把至多一个 65535 字节分片排入共享写入批次。
         * @param Buffer 输入缓冲，须保持有效且不变至等待结束。
         * @param[out] Error 队列接纳结果；成功时清零，失败时写入原生原因。
         * @return 等待入批并请求冲刷后返回已接纳字节数；失败时返回部分结果。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            if (Closed_ || Stream_->FinSent || Root_->Stopping.load())
            {
                Error = Prism::Fault::MakeErrorCode(Prism::Fault::Code::IoError);
                co_return 0;
            }
            const auto Size = (std::min)(Buffer.size(), std::size_t{65535});
            const auto Result =
                co_await Root_->Writer->QueueWindow(FrameView{Command::Push, Stream_->Id, Buffer.first(Size)},
                    true, std::shared_ptr<const bool>(Stream_, &Stream_->FinSent));
            if (Result.Failure.Failed())
            {
                if (!(Stream_->FinSent && Result.Failure.Code == Prism::Fault::Code::Canceled))
                {
                    Root_->RecordTerminalFailure(Result.Failure);
                    Root_->Stop();
                }
            }
            Error = Prism::Fault::ToNative(Result.Failure);
            co_return Result.PayloadBytes;
        }

        /** @brief 保存子流读取的所有者和借用缓冲。 */
        struct StreamRead final
        {
            /** @brief 保活至读取完成处理结束的载体。 */
            std::shared_ptr<StreamIo> Owner;
            /** @brief 调用方借用至读取完成处理结束的输出缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存子流写入的所有者和借用缓冲。 */
        struct StreamWrite final
        {
            /** @brief 保活至写入完成处理结束的载体。 */
            std::shared_ptr<StreamIo> Owner;
            /** @brief 调用方借用至写入完成处理结束的只读缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 驱动 AnyTLS 子流的一次异步读取。 */
        struct ReadWork final
        {
            /**
             * @brief 运行一次异步读取组合操作。
             * @tparam State 组合操作的状态类型。
             * @param Operation 由组合框架移交的状态对象。
             * @param Input 读取载体和借用缓冲；完成处理返回前保持有效。
             */
            template <class State>
            auto operator()(State Operation, StreamRead Input) const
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

        /** @brief 驱动 AnyTLS 子流的一次异步写入。 */
        struct WriteWork final
        {
            /**
             * @brief 运行一次异步写入组合操作。
             * @tparam State 组合操作的状态类型。
             * @param Operation 由组合框架移交的状态对象。
             * @param Input 写入载体和借用缓冲；完成处理返回前保持有效。
             */
            template <class State>
            auto operator()(State Operation, StreamWrite Input) const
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
         * @brief 启动一次保存 owner 和缓冲的组合 I/O 操作。
         * @tparam Work 负责运行单次操作的组合工作类型。
         * @tparam Input 按值移交给工作类型的读取或写入输入。
         * @param Value 按值移交给组合操作的载体和借用缓冲。
         * @param Handler 接收一次 I/O 结果并保留关联的完成处理。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 发送子流 FIN 并发布唯一完成结果。
         * @param Root 非空根状态，提供写入器和终态记录。
         * @param Stream 非空子流状态，提供流标识和 FIN 完成信号。
         * @return 等待 FIN 写出或根停止路径结束；结果同时提交给 FIN 等待者。
         */
        static auto Finish(std::shared_ptr<State> Root, std::shared_ptr<StreamState> Stream)
            -> Net::awaitable<void>
        {
            if (Root->Stopping.load())
            {
                Stream->CompleteFin({Prism::Fault::Code::Canceled});
                co_return;
            }
            Prism::Fault::Failure Failure;
            try
            {
                const auto Result = co_await Root->Writer->Send({Command::Fin, Stream->Id});
                Failure = Result.Failure;
            }
            catch (...)
            {
                Failure = FailureFromException(std::current_exception());
            }
            Stream->CompleteFin(Failure);
            if (Failure.Failed())
            {
                Root->RecordTerminalFailure(Failure);
                Root->Stop();
            }
        }

        /**
         * @brief 启动受任务注册表追踪的 FIN 发送协程。
         * @note 已发送或根停止时不重复启动；启动失败会立即发布完成结果。
         */
        auto SendFin()
            -> void
        {
            if (Stream_->FinSent || Root_->Stopping.load())
                return;
            Stream_->FinSent = true;
            Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Stream_->Identity),
                .StartOnSubmit = true};
            try
            {
                const auto Started = Stream_->Tasks->SpawnTracked(std::move(Request), Finish(Root_, Stream_));
                if (Started)
                    return;
                Stream_->CompleteFin(Started.error());
                Root_->RecordTerminalFailure(Started.error());
                Root_->Stop();
            }
            catch (...)
            {
                const auto Failure = FailureFromException(std::current_exception());
                Stream_->CompleteFin(Failure);
                Root_->RecordTerminalFailure(Failure);
                Root_->Stop();
            }
        }

        /**
         * @brief 保存首个半关闭结果并异步通知全部等待者。
         * @param Failure 要共享的 FIN 写出结果。
         */
        auto CompleteShutdown(const Prism::Fault::Failure Failure)
            -> void
        {
            if (ShutdownFinished_)
                return;
            ShutdownFinished_ = true;
            ShutdownFailure_ = Failure;
            while (!ShutdownWaiters_.empty())
            {
                auto Handler = std::move(ShutdownWaiters_.front());
                ShutdownWaiters_.pop_front();
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Failure});
            }
        }

        /** @brief 共享持有的根会话和帧写入器。 */
        std::shared_ptr<State> Root_;
        /** @brief 共享持有的子流队列、FIN 和任务状态。 */
        std::shared_ptr<StreamState> Stream_;
        /** @brief 先保存预读、后保存从子流通道接收的拥有型字节。 */
        std::vector<std::byte> Pending_;
        /** @brief 已从 Pending_ 交付给调用方的字节偏移。 */
        std::size_t Offset_{0};
        /** @brief 是否已通过 OnClose 关闭本地读取方向。 */
        bool Closed_{false};
        /** @brief 是否已启动唯一写半关闭协程。 */
        bool ShutdownStarted_{false};
        /** @brief 是否已发布写半关闭的粘滞结果。 */
        bool ShutdownFinished_{false};
        /** @brief 写半关闭首次完成的结果。 */
        Prism::Fault::Failure ShutdownFailure_;
        /** @brief 等待共享写半关闭结果并保有本载体的完成处理。 */
        std::deque<Completion> ShutdownWaiters_;
    };
} // namespace Prism::Anytls::Detail

#include <Prism/Protocols/Proxy/AnyTls/Session/RelayIo.hpp>
