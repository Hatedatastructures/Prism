/** @file ReplayIo.cpp @brief 有界候选捕获、重放、提交与关闭权限实现。 */
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstring>
#include <expected>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /**
         * @brief 判断当前线程是否运行在 Replay 执行域。
         * @param Executor 待检查的类型擦除执行器。
         * @return 当前线程属于受支持的 strand 或 io_context 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsReplayWorker(const Net::any_io_executor& Executor) noexcept
            -> bool
        {
            if (const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>())
                return Strand->running_in_this_thread();
            if (const auto* Strand = Executor.target<Net::strand<Net::io_context::executor_type>>())
                return Strand->running_in_this_thread();
            if (const auto* Io = Executor.target<Net::io_context::executor_type>())
                return Io->running_in_this_thread();
            return false;
        }
    } // namespace

    /** @brief 为回放层管理可撤销的中继预约。 */
    class ReplayIo::RelayLease final : public Detail::IoLease<IoTransport::IoSequence>
    {
    public:
        using Base = Detail::IoLease<IoTransport::IoSequence>;
        using Base::Base;
    };

    auto ReplayIo::Create(const SharedIoTransport& Inner, ReplayOptions Options)
        -> std::expected<std::shared_ptr<ReplayIo>, Fault::Failure>
    {
        if (!Inner || !Options.Bytes || Options.MaxBytes == 0)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Options.MaxBytes > Options.Bytes->BlockSize())
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
        return std::shared_ptr<ReplayIo>(new ReplayIo(Inner, std::move(Options)));
    }

    auto ReplayIo::Rewind() noexcept
        -> ControlResult
    {
        if (!CanRewind())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        Offset_ = 0;
        return {};
    }

    auto ReplayIo::Commit() noexcept
        -> void
    {
        Committed_ = true;
        if (Offset_ == Cache_.Size())
        {
            Cache_.Release();
            Offset_ = 0;
        }
    }

    auto ReplayIo::Release()
        -> SharedIoTransport
    {
        if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || Offset_ != Cache_.Size())
            return {};
        return std::move(Inner_);
    }

    /**
     * @brief 先交付尚未消费的前缀，再驱动下层字节流。
     * @details Close 撤销预约，在途操作退出后归还。
     */
    class ReplayIo::RelayByteStream final : public ByteStream, public Detail::TlsDirect
    {
    public:
        /**
         * @brief 接管回放载体的中继租约和下层字节流。
         * @param Owner 在借用期间持有的回放载体。
         * @param Lease 管理回放层预约和撤销状态的租约。
         * @param Inner 已取得的下层字节流。
         */
        RelayByteStream(std::shared_ptr<ReplayIo> Owner, std::shared_ptr<RelayLease> Lease,
            std::unique_ptr<ByteStream> Inner)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease)), Inner_(std::move(Inner))
        {
        }

        /** @brief 清除载体的借用标记并释放已固定的双向下层流。 */
        ~RelayByteStream() override
        {
            Owner_->RelayLease_.reset();
            Owner_->DirectWriteBorrowed_ = false;
            Owner_->RelayBorrowed_ = false;
            if (DuplexPinned_)
            {
                Inner_.reset();
            }
        }

        /**
         * @brief 先读取缓存前缀，再读取下层字节流。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至操作完成。
         * @return 等待读取后交付字节数和失败；撤销或并发读取分别报告 Canceled 或 WouldBlock。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};
            if (Owner_->Offset_ < Owner_->Cache_.Size())
            {
                const auto Count = (std::min)(Buffer.size(), Owner_->Cache_.Size() - Owner_->Offset_);
                std::memcpy(Buffer.data(), Owner_->Cache_.Bytes().data() + Owner_->Offset_, Count);
                Owner_->Offset_ += Count;
                if (Owner_->Committed_ && Owner_->Offset_ == Owner_->Cache_.Size())
                {
                    Owner_->Cache_.Release();
                    Owner_->Offset_ = 0;
                }
                co_return Prism::IoResult{Count, {}};
            }
            if (Owner_->StoredFailure_.Failed())
                co_return Prism::IoResult{0, Owner_->StoredFailure_};
            if (!Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->ReadSome(Buffer);
        }

        /**
         * @brief 在已提交回放后向下层写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入后交付字节数和失败；撤销或并发写入分别报告 Canceled 或 WouldBlock。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Owner_->Committed_ || !Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            Owner_->Wrote_ = true;
            co_return co_await Inner_->WriteSome(Buffer);
        }

        /**
         * @brief 在拥有关闭权时向下层提交写半关闭。
         * @return 等待下层结果；撤销、并发写入或无关闭权时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (Lease_->IsRevoked())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (WriteActive_)
                co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Owner_->OwnsClose() || !Inner_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            co_return co_await Inner_->ShutdownWrite();
        }

        /**
         * @brief 获取回放载体的执行器。
         * @return 载体使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

        /**
         * @brief 获取下层直通能力的 TCP 叶子。
         * @return 下层直通能力提供的叶子；不支持或无叶子时为空。
         */
        [[nodiscard]] auto Leaf() noexcept
            -> Reliable* override
        {
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
            if (Inner)
            {
                return Inner->Leaf();
            }
            return nullptr;
        }

        /**
         * @brief 将中继租约调整为仅写借用。
         * @return 租约有效且下层准备成功时为 true，否则为 false。
         */
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept
            -> bool override
        {
            if (Lease_->IsRevoked())
                return false;
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
            if (!Inner || !Inner->PrepareWriteOnlyLease())
                return false;
            Lease_->ReleaseReservation();
            Owner_->DirectWriteBorrowed_ = true;
            Owner_->RelayBorrowed_ = false;
            return true;
        }

        /**
         * @brief 尝试从仅写借用升级为双向中继借用。
         * @return 本层预约和下层均升级成功时为 true，否则为 false。
         * @note 前缀未消费完、存在终态或操作在途时不升级。
         */
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept
            -> bool override
        {
            try
            {
                if (!Owner_->Committed_ || !Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ ||
                    !Owner_->IoIdle() || Owner_->Offset_ != Owner_->Cache_.Size() ||
                    Owner_->StoredFailure_.Failed() || !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Owner_->AcquireIoSequence();
                auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
                if (!Reservation || !Inner || !Inner->TryUpgradeToDuplex())
                    return false;
                Lease_->RestoreReservation(std::move(*Reservation));
                DuplexPinned_ = true;
                Owner_->DirectWriteBorrowed_ = false;
                Owner_->RelayBorrowed_ = true;
                return true;
            }
            catch (...)
            {
                return false;
            }
        }

        /**
         * @brief 查询双向借用及下层直通能力是否仍有效。
         * @return 双向借用未撤销且下层有效时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDuplexValid() const noexcept
            -> bool override
        {
            const auto* Inner = dynamic_cast<const Detail::TlsDirect*>(Inner_.get());
            return DuplexPinned_ && !Lease_->IsRevoked() && Inner && Inner->IsDuplexValid();
        }

        /**
         * @brief 同时取得回放层和下层的操作预约。
         * @return 成功时返回共享保活的组合预约；任一预约失败或租约撤销时为空。
         */
        [[nodiscard]] auto AcquireOperationLease()
            -> std::shared_ptr<void> override
        {
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
            if (Lease_->IsRevoked() || !Inner)
                return {};
            auto Own = Owner_->AcquireIoSequence();
            if (!Own)
                return {};
            auto Child = Inner->AcquireOperationLease();
            if (!Child)
                return {};
            return std::make_shared<OperationActivity>(std::move(*Own), std::move(Child));
        }

    private:
        /** @brief 共同持有回放层与下层操作的活动预约。 */
        class OperationActivity final
        {
        public:
            /**
             * @brief 接管回放层和下层的操作预约。
             * @param Own 按值移交的回放层预约。
             * @param Child 按值持有的下层预约。
             */
            OperationActivity(IoTransport::IoSequence Own, std::shared_ptr<void> Child)
                : Own_(std::move(Own)), Child_(std::move(Child))
            {
            }

        private:
            /** @brief 保活回放层操作的预约。 */
            IoTransport::IoSequence Own_;
            /** @brief 保活下层操作的预约。 */
            std::shared_ptr<void> Child_;
        };

        /** @brief 在操作退出时复位忙状态并通知租约。 */
        struct BusyReset final
        {
            /** @brief 本次操作占用的方向标记。 */
            bool& Active;
            /** @brief 在操作退出时通知的租约。 */
            RelayLease& Lease;

            /** @brief 清除方向占用并归还租约中的在途计数。 */
            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        /** @brief 借用流持有的回放载体。 */
        std::shared_ptr<ReplayIo> Owner_;
        /** @brief 记录撤销及在途操作的回放租约。 */
        std::shared_ptr<RelayLease> Lease_;
        /** @brief 借用的下层字节流。 */
        std::unique_ptr<ByteStream> Inner_;
        /** @brief 是否已固定双向直通借用。 */
        bool DuplexPinned_{false};
        /** @brief 是否有读取操作在途。 */
        bool ReadActive_{false};
        /** @brief 是否有写入或写半关闭操作在途。 */
        bool WriteActive_{false};
    };

    auto ReplayIo::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        try
        {
            if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ ||
                !IsReplayWorker(Executor()) || !IoIdle())
                return {};
            auto Owner = std::static_pointer_cast<ReplayIo>(weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto InnerStream = Inner_->AcquireRelayStream();
            if (!InnerStream || InnerStream->Executor() != Executor())
                return {};
            auto Lease = std::make_shared<RelayLease>(std::move(*Sequence));
            auto Stream = std::make_unique<RelayByteStream>(std::move(Owner), Lease, std::move(InnerStream));
            RelayLease_ = Lease;
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    /** @brief 读取完成时尝试捕获数据并交付结果。
     * @note 载体和借用缓冲须保持有效至本回调完成。 */
    class ReplayIo::CaptureCompletion final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        /** @brief 回放载体使用的关联执行器类型。 */
        using executor_type = ExecutorType;

        /**
         * @brief 保存回放载体、读取缓冲和完成回调。
         * @param Owner 借用的回放载体，须保持有效至本回调完成。
         * @param Buffer 借用的读取缓冲，须保持有效至本回调完成。
         * @param Handler 接收读取结果的完成回调。
         */
        CaptureCompletion(ReplayIo* Owner, std::span<std::byte> Buffer, Completion Handler)
            : AssociatedCompletion(std::move(Handler)), Owner_(Owner), Buffer_(Buffer)
        {
        }

        /**
         * @brief 获取回放载体的执行器。
         * @return 载体使用的执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Owner_->Executor();
        }

        /**
         * @brief 保存已读字节及终态，再投递读取结果。
         * @param Result 下层读取的字节数和失败原因；超出缓冲时改为参数错误。
         */
        auto operator()(IoResult Result)
            -> void
        {
            if (Result.Bytes > Buffer_.size())
                Result = {0, {Fault::Code::InvalidArgument}};
            if (Result.Bytes != 0)
            {
                const auto Size = Owner_->Cache_.Size();
                const auto Resized = Owner_->Cache_.Resize(Size + Result.Bytes);
                if (!Resized)
                {
                    Result.Failure = Resized.error();
                    Prism::IoTransport::PostResult(Owner_->Executor(), std::move(Handler_), Result);
                    return;
                }
                std::memcpy(Owner_->Cache_.WritableBytes().data() + Size, Buffer_.data(), Result.Bytes);
                Owner_->Offset_ += Result.Bytes;
            }
            Owner_->StoredFailure_ = Result.Failure;
            Prism::IoTransport::PostResult(Owner_->Executor(), std::move(Handler_), Result);
        }

    private:
        /** @brief 执行回调期间借用的回放载体。 */
        ReplayIo* Owner_;
        /** @brief 执行回调期间借用的接收缓冲。 */
        std::span<std::byte> Buffer_;
    };

    auto ReplayIo::CloseUnderlying()
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Self = std::static_pointer_cast<ReplayIo>(shared_from_this());
        if (Self->ClosingUnderlying_.exchange(true, std::memory_order_acq_rel))
            co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});

        /** @brief 在作用域退出时清除升级活动标志。 */
        struct EscalationGuard final
        {
            /** @brief 关闭下层操作的并发占用标志。 */
            std::atomic_bool& Active;

            /** @brief 关闭操作退出时清除占用标志。 */
            ~EscalationGuard()
            {
                Active.store(false, std::memory_order_release);
            }
        } Guard{Self->ClosingUnderlying_};

        co_await Net::dispatch(Self->Executor(), Net::use_awaitable);

        const auto ExistingClose = co_await Self->CloseReceipt()->AwaitCloseDispatch();
        if (!ExistingClose)
            co_return std::unexpected(ExistingClose.error());

        if (!Self->UnderlyingCloseDelivered_ && Self->Inner_)
        {
            const auto Closed = Self->Inner_->Close();
            if (!Closed)
                co_return Closed;
            const auto ChildClose = co_await Self->Inner_->CloseReceipt()->AwaitCloseDispatch();
            if (!ChildClose)
                co_return std::unexpected(ChildClose.error());
            Self->Activity_.RequireChildDrain();
            Self->UnderlyingCloseDelivered_ = true;
        }
        Self->Mode_ = ReplayMode::Owned;
        const auto Closed = Self->IoTransport::Close();
        if (!Closed)
            co_return Closed;
        const auto CloseDispatch = co_await Self->CloseReceipt()->AwaitCloseDispatch();
        if (!CloseDispatch)
            co_return std::unexpected(CloseDispatch.error());
        co_return Closed;
    }

    auto ReplayIo::OwnsClose() const noexcept
        -> bool
    {
        return Committed_ || Mode_ == ReplayMode::Owned;
    }

    auto ReplayIo::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            return;
        }
        if (Offset_ < Cache_.Size())
        {
            const auto Count = (std::min)(Buffer.size(), Cache_.Size() - Offset_);
            std::memcpy(Buffer.data(), Cache_.Bytes().data() + Offset_, Count);
            Offset_ += Count;
            if (Committed_ && Offset_ == Cache_.Size())
            {
                Cache_.Release();
                Offset_ = 0;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Count, {}});
            return;
        }
        if (StoredFailure_.Failed())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, StoredFailure_});
            return;
        }
        if (Committed_ || Wrote_)
        {
            Cache_.Release();
            Offset_ = 0;
            Inner_->ReadSome(Buffer, std::move(Handler));
            return;
        }
        if (Cache_.Size() >= MaxBytes_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::OversizedMsg}});
            return;
        }
        if (Cache_.Capacity() == 0)
        {
            auto Bytes = Bytes_->TryAcquire(0);
            if (!Bytes)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Bytes.error()});
                return;
            }
            Cache_ = std::move(*Bytes);
        }
        const auto Window = Buffer.first((std::min)(Buffer.size(), MaxBytes_ - Cache_.Size()));
        Inner_->ReadSome(Window, CaptureCompletion(this, Window, std::move(Handler)));
    }

    auto ReplayIo::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_ || (!Committed_ && !WritesEnabled_))
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Wrote_ = true;
        Inner_->WriteSome(Buffer, std::move(Handler));
    }

    auto ReplayIo::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!OwnsClose() || !Inner_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Inner_->WriteShutdown(std::move(Handler));
    }

    auto ReplayIo::OnClose()
        -> ControlResult
    {
        if (auto Lease = RelayLease_.lock())
            Lease->Revoke();
        if (!Inner_)
            return {};
        if (!OwnsClose())
        {
            return {};
        }
        if (UnderlyingCloseDelivered_)
            return {};
        const auto Result = Inner_->Close();
        if (Result)
        {
            Activity_.RequireChildDrain();
            UnderlyingCloseDelivered_ = true;
        }
        return Result;
    }

    auto ReplayIo::OnCancel()
        -> ControlResult
    {
        if (OwnsClose() && Inner_)
            return Inner_->Cancel();
        return {};
    }

    ReplayIo::ReplayIo(SharedIoTransport Inner, ReplayOptions Options)
        : IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Bytes_(std::move(Options.Bytes)),
          MaxBytes_(Options.MaxBytes), Mode_(Options.Mode),
          Activity_(IoTransport::Activity(), Inner_->Activity())
    {
        if (Mode_ == ReplayMode::Owned)
            WritesEnabled_ = true;
    }

} // namespace Prism::Transport
