/** @file StreamTransfer.cpp @brief Mux 虚拟流传输适配器实现。 */
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Multiplex/StreamTransfer.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <exception>

#include <stdexcept>
#include <system_error>
#include <utility>

namespace Prism::Mux
{
    namespace
    {
        /**
         * @brief 判断当前线程是否运行受支持的流执行域。
         * @param Executor 待检查的 strand 或 io_context 执行器。
         * @return 受支持的执行域正在当前线程运行时为 true，其他情况为 false。
         */
        [[nodiscard]] auto IsStreamWorker(const Net::any_io_executor& Executor) noexcept
            -> bool
        {
            return Prism::Executor::RunningInThisThreadOrIo(Executor);
        }
        /** @brief 保活 StreamTx 并转发完成回调关联属性的直连完成处理器。 */
        struct StreamIoCompletion final
        {
            using executor_type = Net::associated_executor_t<Prism::IoTransport::Completion>;
            using allocator_type = Net::associated_allocator_t<Prism::IoTransport::Completion>;
            using cancellation_slot_type =
                Net::associated_cancellation_slot_t<Prism::IoTransport::Completion>;

            std::shared_ptr<StreamTx> Owner;
            Prism::IoTransport::Completion Handler;

            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Net::get_associated_executor(Handler);
            }

            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return Net::get_associated_allocator(Handler);
            }

            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return Net::get_associated_cancellation_slot(Handler);
            }

            auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
                -> void
            {
                Owner.reset();
                if (Failure)
                {
                    try
                    {
                        std::rethrow_exception(Failure);
                    }
                    catch (const boost::system::system_error& Error)
                    {
                        Result = Prism::IoResult{0,
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))};
                    }
                    catch (...)
                    {
                        Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                    }
                }
                if (Handler)
                {
                    std::move(Handler)(Result);
                }
            }
        };
    } // namespace

    /** @brief 将多路复用子流接入字节流中继接口。 */
    class StreamTx::RelayStream final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 接管流适配器及其独占 I/O 租约。
         * @param Owner 按值持有的流适配器。
         * @param Lease 移交的 I/O 序列租约。
         */
        RelayStream(std::shared_ptr<StreamTx> Owner, IoSequence Lease)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease))
        {
        }

        /** @brief 清除独占借用标志，随后释放 I/O 序列租约。 */
        ~RelayStream() override
        {
            Owner_->RelayBorrowed_ = false;
        }

        /**
         * @brief 同线程同步排空已缓冲的虚拟流读数据，免去协程帧分配。
         * @param[out] Buffer 接收缓冲。
         * @return 有就绪数据时返回结果，否则返回空值以回退异步读。
         */
        [[nodiscard]] auto TryReadSomeSync(const std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            const auto SyncCount = Owner_->Handle_->TryReadSomeSync(AsU8(Buffer));
            if (!SyncCount)
            {
                return std::nullopt;
            }
            return Prism::IoResult{*SyncCount, {}};
        }

        /**
         * @brief 借用接收缓冲读取虚拟流。
         * @param[out] Buffer 接收缓冲，须保持有效至协程结束。
         * @return 等待读取结果；开始前已取消时返回零字节和 Canceled。
         * @note 调用方须保活本适配器至协程结束。
         */
        [[nodiscard]] auto ReadSome(const std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            co_return co_await Owner_->ReadPartial(Buffer);
        }

        /**
         * @brief 借用输入缓冲写入虚拟流。
         * @param Buffer 输入缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结果；开始前已取消时返回零字节和 Canceled。
         * @note 调用方须保活本适配器至协程结束。
         */
        [[nodiscard]] auto WriteSome(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            std::error_code ErrorCode;
            const auto Count = co_await Owner_->WritePartial(Buffer, ErrorCode);
            co_return Prism::IoResult{Count, Prism::Fault::FromNative(ErrorCode)};
        }

        /**
         * @brief 请求发送虚拟流 FIN 并传播真实发送结果。
         * @return 开始前取消时返回 Canceled；否则等待 FIN 发送结果。
         * @note 调用方须保活本适配器至协程结束。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            const auto Result = co_await Owner_->ShutdownWriteResult();
            if (Result.Failure.Failed())
                co_return std::unexpected(Result.Failure);
            co_return ControlResult{};
        }

        /**
         * @brief 获取被借用流的执行器。
         * @return 流适配器的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        /** @brief 由中继适配器保活的流适配器。 */
        std::shared_ptr<StreamTx> Owner_;
        /** @brief 中继期间持有的独占 I/O 序列租约。 */
        IoSequence Lease_;
    };

    StreamTx::StreamTx(std::shared_ptr<StreamHandle<>> Handle)
        : Prism::IoTransport(RequireExecutor(Handle)), Handle_(std::move(Handle))
    {
        if (!Handle_)
        {
            throw std::invalid_argument("StreamTx requires a StreamHandle");
        }
        const auto Tasks = Handle_->Tasks();
        if (!Tasks)
        {
            throw std::invalid_argument("StreamTx requires a TaskRegistry");
        }
        const auto Reclaimer = Tasks->Reclaimer();
        if (!Reclaimer)
        {
            throw std::invalid_argument("StreamTx requires a TaskRegistry Reclaimer");
        }
        Terminations_ = std::make_shared<Prism::Lifecycle::DrainFence>(Reclaimer);
    }

    auto StreamTx::Executor() const
        -> Net::any_io_executor
    {
        return Handle_->Executor();
    }

    auto StreamTx::StartRead(const std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto Owner = std::static_pointer_cast<StreamTx>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), ReadPartial(Buffer),
            StreamIoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto StreamTx::StartWrite(const std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto Owner = std::static_pointer_cast<StreamTx>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), WritePartialResult(Buffer),
            StreamIoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto StreamTx::OnClose()
        -> ControlResult
    {
        Submit(Termination::Close);
        return {};
    }

    auto StreamTx::Reset()
        -> void
    {
        Submit(Termination::Reset);
    }

    auto StreamTx::StartWriteShutdown(Completion Handler)
        -> void
    {
        auto Owner = std::static_pointer_cast<StreamTx>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), ShutdownWriteResult(),
            StreamIoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto StreamTx::DrainTerminations()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await Terminations_->Drain();
    }

    auto StreamTx::OnCancel()
        -> ControlResult
    {
        auto Handle = Handle_;
        Net::dispatch(Handle->Executor(), [Handle]() { Handle->Cancel(); });
        return {};
    }

    auto StreamTx::IsOpen() const
        -> bool
    {
        return Handle_->IsOpen();
    }

    auto StreamTx::Handle() const noexcept
        -> std::shared_ptr<StreamHandle<>>
    {
        return Handle_;
    }

    auto StreamTx::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        if (RelayBorrowed_ || !Handle_ || !IsOpen() || !IsStreamWorker(Executor()) || !IoIdle())
            return {};
        try
        {
            auto Owner = std::static_pointer_cast<StreamTx>(IoTransport::shared_from_this());
            auto Lease = AcquireIoSequence();
            if (!Lease)
                return {};
            auto Stream = std::make_unique<RelayStream>(std::move(Owner), std::move(*Lease));
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    auto StreamTx::RequireExecutor(const std::shared_ptr<StreamHandle<>>& Handle)
        -> Net::any_io_executor
    {
        if (!Handle)
        {
            throw std::invalid_argument("StreamTx requires a StreamHandle");
        }
        return Handle->Executor();
    }

    auto StreamTx::Finish(FinishRequest Request)
        -> Net::awaitable<void>
    {
        /** @brief 离开作用域时归还流终止活动屏障。 */
        struct Completion final
        {
            /** @brief 跟踪本次终止任务的共享排空屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;

            /** @brief 归还本次终止任务的屏障活动计数。 */
            ~Completion()
            {
                Barrier->Leave();
            }
        } Done{Request.Barrier};

        if (Request.Action == Termination::Fin)
        {
            (void)co_await Request.Handle->Shutdown();
        }
        else if (Request.Action == Termination::Reset)
        {
            co_await Request.Handle->Reset();
        }
        else
        {
            (void)co_await Request.Handle->Shutdown();
            co_await Request.Handle->Close();
        }
    }

    auto StreamTx::ShutdownWriteResult()
        -> Net::awaitable<Prism::IoResult>
    {
        struct FenceGuard final
        {
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;

            ~FenceGuard()
            {
                if (Barrier)
                {
                    Barrier->Leave();
                }
            }
        };

        if (!Terminations_->Enter())
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::Blocked}};
        }
        FenceGuard Guard{Terminations_};
        const auto ErrorValue = co_await Handle_->Shutdown();
        if (ErrorValue)
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(ErrorValue)};
        }
        co_return Prism::IoResult{0, {}};
    }

    auto StreamTx::ReadPartial(const std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        const auto Count = co_await Handle_->ReadSome(AsU8(Buffer));
        if (Count != 0)
            co_return Prism::IoResult{Count, {}};
        const auto ReadCanceled = Handle_->ConsumeReadCancellation();
        if (const auto Failure = Handle_->PeerFailure())
            co_return Prism::IoResult{0, *Failure};
        if (Handle_->IsPeerEof())
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof))};
        if (ReadCanceled)
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(Prism::Fault::MakeErrorCode(Prism::Fault::Code::Canceled))};
        co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::UnexpectedEof))};
    }

    auto StreamTx::WritePartial(const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto ErrorValue = co_await Handle_->WriteAll(AsU8(Buffer));
        if (ErrorValue)
        {
            ErrorCode = ErrorValue;
            co_return 0;
        }
        ErrorCode.clear();
        co_return Buffer.size();
    }

    auto StreamTx::WritePartialResult(const std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        std::error_code ErrorCode;
        const auto Count = co_await WritePartial(Buffer, ErrorCode);
        co_return Prism::IoResult{Count, Prism::Fault::FromNative(ErrorCode)};
    }

    auto StreamTx::Submit(const Termination Action)
        -> void
    {
        const auto Handle = Handle_;
        const auto Tasks = Handle->Tasks();
        if (!Tasks)
        {
            Net::dispatch(Handle->Executor(), [Handle] { Handle->CloseOnExecutor(); });
            return;
        }
        Prism::Lifecycle::TaskRequest Request;
        Request.Context = Handle->RetirementContext();
        Request.StartOnSubmit = true;
        const auto Weak = std::weak_ptr<StreamHandle<>>(Handle);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        if (Terminations_->Enter())
        {
            if (Tasks->SpawnTracked(std::move(Request), Finish({Handle, Terminations_, Action})))
            {
                return;
            }
            Terminations_->Leave();
        }
        Net::dispatch(Handle->Executor(), [Handle] { Handle->CloseOnExecutor(); });
    }
} // namespace Prism::Mux
